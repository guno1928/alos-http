//go:build linux && amd64

package core

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/guno1928/turbo"
)

const (
	inlineWatchTick      = time.Millisecond
	inlineWatchIdleTicks = 100
	inlineBatchBudget    = 2 * time.Millisecond
	inlineYieldEvery     = time.Millisecond
	inlineTailOverrun    = inlineBatchBudget / 4
	costSmoothing        = 4
	costSampleEvery      = 64
	inlineHandedOff      = ^uint64(0)
	inlineCarryMax       = 1 << 16
	inlineSpillTailMax   = handlerPoolWorkersPerLoop
	h1InlineBurstMax     = 32
	h2InlineTurnStreams  = 8
)

var errEpollLoopHandedOff = errors.New("epoll: event loop handed to a successor")

var inlineHandoffs atomic.Uint64

type inlineTask struct {
	conn   *epollConn
	stream *H2Stream
	route  uintptr
	ws     *wsLoopConn
	turn   bool
}

type inlineWatchdog struct {
	mu      sync.Mutex
	workers []*epollWorker
	loops   atomic.Int32
	active  bool
	_       [CacheLineSize]byte
	parked  atomic.Bool
	_       [CacheLineSize]byte
	wake    chan struct{}
	ticks   atomic.Uint64
	wakeups atomic.Uint64
}

func (s *Server) inlineDispatchEnabled() bool {
	return s.config.InlineHandlers || !s.config.DisableInlineHandlers
}

func (iw *inlineWatchdog) add(w *epollWorker) {
	iw.mu.Lock()
	if iw.wake == nil {
		iw.wake = make(chan struct{}, 1)
	}
	iw.workers = append(iw.workers, w)
	iw.loops.Store(int32(len(iw.workers)))
	start := !iw.active
	iw.active = true
	iw.mu.Unlock()
	if start {
		go iw.run()
	}
}

func (iw *inlineWatchdog) remove(w *epollWorker) {
	iw.mu.Lock()
	for i, cur := range iw.workers {
		if cur == w {
			last := len(iw.workers) - 1
			iw.workers[i] = iw.workers[last]
			iw.workers[last] = nil
			iw.workers = iw.workers[:last]
			iw.loops.Store(int32(last))
			break
		}
	}
	iw.signal()
	iw.mu.Unlock()
}

func (iw *inlineWatchdog) signal() {
	select {
	case iw.wake <- struct{}{}:
	default:
	}
}

func (iw *inlineWatchdog) run() {
	go goroutineProbeOnce.Do(locateGoroutineStatus)
	idle := 0
	for {
		turbo.Sleep(inlineWatchTick)
		iw.ticks.Add(1)
		busy, live := iw.scan()
		if !live {
			return
		}
		if busy {
			idle = 0
			continue
		}
		if idle++; idle < inlineWatchIdleTicks {
			continue
		}
		idle = 0
		if !iw.park() {
			return
		}
	}
}

func (iw *inlineWatchdog) park() bool {
	select {
	case <-iw.wake:
	default:
	}
	iw.parked.Store(true)
	busy, live := iw.scan()
	if !live {
		return false
	}
	if !busy {
		<-iw.wake
		iw.wakeups.Add(1)
	}
	iw.parked.Store(false)
	_, live = iw.scan()
	return live
}

func (iw *inlineWatchdog) scan() (busy, live bool) {
	iw.mu.Lock()
	defer iw.mu.Unlock()
	if len(iw.workers) == 0 {
		iw.parked.Store(false)
		iw.active = false
		return false, false
	}
	for _, w := range iw.workers {
		if w.checkInlineStall() {
			busy = true
		}
	}
	return busy, true
}

func (w *epollWorker) checkInlineStall() bool {
	run := w.inlineRun.Load()
	if run == 0 || run == inlineHandedOff {
		w.inlineSeen = 0
		return false
	}
	if run != w.inlineSeen {
		w.inlineSeen = run
		return true
	}
	if w.waitsForCPU() {
		return true
	}
	w.inlineSeen = 0
	w.handOff(run, false)
	return false
}

func (w *epollWorker) handOff(seq uint64, structural bool) {
	if !w.inlineRun.CompareAndSwap(seq, inlineHandedOff) {
		return
	}
	if w.inlineRoute != 0 {
		w.server.Router.noteHandOff(w.inlineRoute, structural, w.server.inlineWatch.loops.Load())
	}
	inlineHandoffs.Add(1)
	w.handlerCost, w.costSampleAt, w.costSampleIn = int64(inlineWatchTick), 0, 0
	w.resumed = true
	go w.runSuccessor()
}

func (w *epollWorker) runSuccessor() {
	if err := w.run(); err != errEpollLoopHandedOff {
		w.loopErr <- err
	}
}

func (w *epollWorker) leaveInline(c *epollConn, seq *uint64) {
	if s := *seq; s != 0 {
		*seq = 0
		c.trust.revoke()
		w.handOff(s, true)
	}
}

func (w *epollWorker) endInlineHandler(seq *uint64, exiting bool) {
	s := *seq
	*seq = 0
	if exiting && s != 0 {
		w.handOff(s, false)
	}
}

func (w *epollWorker) observeInlineRun(c *epollConn, route uintptr, seq uint64, start int64, exited bool) {
	if seq == 0 || (w.inlineRun.Load() == seq && !exited) {
		return
	}
	c.trust.revoke()
	w.server.Router.observeHandedOff(route, turbo.Since(start), exited)
}

func (w *epollWorker) inlinePending() bool {
	return w.inlineHead < len(w.inlineQ)
}

func (w *epollWorker) inlineCandidate() bool {
	srv := w.server
	if !w.inlineAll && !srv.Router.hasInlineRoutes() {
		return false
	}
	return srv.proxy.Load() == nil && srv.httpRouter.Load() == nil
}

func (w *epollWorker) pickInline(c *epollConn, req *Request) (HandlerFunc, *inlineRoute, bool) {
	r := w.server.Router
	handler := r.Lookup(req.Method, req.Path, req)
	if !w.inlineAll && !r.isInlineRoute(handler) {
		return handler, nil, false
	}
	if route, demoted := r.demotedInline(handlerIdentity(handler)); demoted {
		return handler, route, route.trusts(c)
	}
	return handler, nil, true
}

func (w *epollWorker) queueH1Inline(c *epollConn) bool {
	handler, route, inline := w.pickInline(c, &c.req)
	if c.h1DispatchFast {
		c.h1Handler = handler
	}
	c.h1Route = route
	if !inline {
		return false
	}
	w.inlineQ = append(w.inlineQ, inlineTask{conn: c, route: handlerIdentity(handler)})
	return true
}

func (w *epollWorker) queueH2Inline(s *H2Stream) bool {
	handler, route, inline := w.pickInline(s.conn, &s.req)
	s.handler = handler
	s.route = route
	s.handlerID = handlerIdentity(handler)
	if !inline {
		return false
	}
	st := &s.conn.h2
	if st.inlineTurns >= h2InlineTurnStreams {
		st.awaitInlineTurn(s)
		w.inlineWaiting++
		return true
	}
	st.inlineTurns++
	w.inlineQ = append(w.inlineQ, inlineTask{stream: s, route: s.handlerID, turn: true})
	return true
}

func (st *tlsWorkerH2State) awaitInlineTurn(s *H2Stream) {
	if len(st.inlineWaiting) == cap(st.inlineWaiting) && st.inlineNext > len(st.inlineWaiting)/2 {
		kept := copy(st.inlineWaiting, st.inlineWaiting[st.inlineNext:])
		clear(st.inlineWaiting[kept:])
		st.inlineWaiting, st.inlineNext = st.inlineWaiting[:kept], 0
	}
	st.inlineWaiting = append(st.inlineWaiting, s)
}

func (w *epollWorker) endInlineTurn(t inlineTask) {
	if !t.turn {
		return
	}
	st := &t.stream.conn.h2
	if st.inlineNext == len(st.inlineWaiting) {
		st.inlineTurns--
		return
	}
	next := st.inlineWaiting[st.inlineNext]
	st.inlineWaiting[st.inlineNext] = nil
	st.inlineNext++
	if st.inlineNext == len(st.inlineWaiting) {
		st.inlineWaiting, st.inlineNext = st.inlineWaiting[:0], 0
	}
	w.inlineWaiting--
	w.inlineQ = append(w.inlineQ, inlineTask{stream: next, route: next.handlerID, turn: true})
}

func (w *epollWorker) inlineQueued() int {
	return len(w.inlineQ) - w.inlineHead + w.inlineWaiting
}

func (w *epollWorker) startInlineBudget() {
	w.inlineDeadline = turbo.Now() + int64(inlineBatchBudget)
	w.inlineSpillAt = w.inlineDeadline
	w.inlineCarried = false
	w.inlineTailEnd = 0
}

func (w *epollWorker) tailFinishesSoon(tail int) bool {
	return w.handlerCost*int64(tail) <= int64(inlineTailOverrun)
}

func (w *epollWorker) startCostSample() {
	if w.costSampleIn > 0 {
		w.costSampleIn--
		return
	}
	w.costSampleAt = MonotonicNanotime()
}

func (w *epollWorker) endCostSample() {
	elapsed := MonotonicNanotime() - w.costSampleAt
	w.costSampleAt = 0
	w.handlerCost += (elapsed - w.handlerCost) / costSmoothing
	if w.handlerCost*inlineSpillTailMax <= int64(inlineTailOverrun) {
		w.costSampleIn = costSampleEvery
	}
}

func (w *epollWorker) keepRunningInline() bool {
	if tail := w.inlineQueued(); w.inlineHead > 0 && tail <= inlineSpillTailMax {
		if w.tailFinishesSoon(tail) {
			if w.inlineTailEnd == 0 {
				w.inlineTailEnd = w.inlineHead + tail
			}
			if w.inlineHead < w.inlineTailEnd {
				return true
			}
			w.carryInline()
			return false
		}
		w.spillFrom(w.inlineHead)
		if w.inlinePending() {
			w.carryInline()
			return false
		}
		w.inlineQ = w.inlineQ[:0]
		w.inlineHead = 0
		return false
	}
	if turbo.Now() > w.inlineDeadline {
		w.carryInline()
		return false
	}
	return true
}

func (w *epollWorker) inlineRunnable() bool {
	return !w.inlineCarried && w.inlinePending()
}

func (w *epollWorker) runInlineQueue() bool {
	for w.inlineHead < len(w.inlineQ) {
		if turbo.Now() > w.inlineSpillAt && !w.keepRunningInline() {
			return true
		}
		t := w.inlineQ[w.inlineHead]
		w.inlineQ[w.inlineHead] = inlineTask{}
		w.inlineHead++
		if t.ws != nil {
			if !w.runWSInline(t.ws) {
				return false
			}
			continue
		}
		if t.stream == nil {
			if !w.runH1InlineBurst(t) {
				return false
			}
			continue
		}
		w.endInlineTurn(t)
		if t.stream.conn.h2.parkedBytes != 0 && w.holdH2(t.stream) {
			continue
		}
		seq := w.beginInlineRun(t.route)
		t.stream.inlineSeq = seq
		t.stream.run(true)
		if !w.inlineRun.CompareAndSwap(seq, 0) {
			return false
		}
		if w.costSampleAt != 0 {
			w.endCostSample()
		}
		if t.stream.resp.BodyLen() >= h2LargeReply {
			w.settleLargeH2(t.stream)
		}
	}
	w.inlineQ = w.inlineQ[:0]
	w.inlineHead = 0
	return true
}

func (w *epollWorker) inlineQueueRunsHandlers() bool {
	for _, t := range w.inlineQ[w.inlineHead:] {
		if t.ws == nil {
			return true
		}
	}
	return false
}

func (w *epollWorker) beginInlineRun(route uintptr) uint64 {
	w.inlineSeq++
	seq := w.inlineSeq
	w.inlineRoute = route
	w.startCostSample()
	w.inlineRun.Store(seq)
	if w.server.inlineWatch.parked.Load() {
		w.server.inlineWatch.signal()
	}
	return seq
}

func (w *epollWorker) runH1InlineBurst(t inlineTask) bool {
	c := t.conn
	for burst := 1; ; burst++ {
		seq := w.beginInlineRun(t.route)
		c.h1InlineSeq = seq
		c.h1InlineRoute = t.route
		c.runH1(true)
		if !w.inlineRun.CompareAndSwap(seq, 0) {
			w.pushH1Done(c)
			return false
		}
		if w.costSampleAt != 0 {
			w.endCostSample()
		}
		if !c.h1FinishesOnLoop() {
			w.pushH1Done(c)
			return true
		}
		queued := len(w.inlineQ)
		w.runH1Finish(c)
		if burst >= h1InlineBurstMax || len(w.inlineQ) != queued+1 || w.inlineQ[queued].conn != c || turbo.Now() > w.inlineDeadline {
			return true
		}
		t = w.inlineQ[queued]
		w.inlineQ[queued] = inlineTask{}
		w.inlineQ = w.inlineQ[:queued]
	}
}

func (c *epollConn) h1FinishesOnLoop() bool {
	return c.resp.sw == nil && c.wsPending == nil && !c.req.connTakenOver && !c.req.hijacked && !c.resp.IsStreamed()
}

func (w *epollWorker) carryLimit() int {
	if w.inlineCarryCap > 0 {
		return w.inlineCarryCap
	}
	return max(inlineCarryMax, w.pool.slotsHeld()*int(w.server.h2MaxStreams()))
}

func (w *epollWorker) carryInline() {
	if keep := w.inlineHead + w.carryLimit(); keep < len(w.inlineQ) {
		w.spillFrom(keep)
	}
	if w.inlineHead >= len(w.inlineQ)-w.inlineHead {
		kept := copy(w.inlineQ, w.inlineQ[w.inlineHead:])
		clear(w.inlineQ[kept:])
		w.inlineQ = w.inlineQ[:kept]
		w.inlineHead = 0
	}
	w.inlineCarried = true
}

func (w *epollWorker) spillFrom(start int) {
	kept := start
	for i := start; i < len(w.inlineQ); i++ {
		t := w.inlineQ[i]
		w.inlineQ[i] = inlineTask{}
		if t.stream != nil && t.stream.conn.h2.parkedBytes != 0 && w.holdH2(t.stream) {
			w.endInlineTurn(t)
			continue
		}
		if t.stream != nil && t.stream.conn.h2.parkedBytes > 0 {
			w.inlineQ[kept] = t
			kept++
			continue
		}
		w.endInlineTurn(t)
		w.spillInline(t)
	}
	w.inlineQ = w.inlineQ[:kept]
}

func (w *epollWorker) spillInline(t inlineTask) {
	if t.stream != nil {
		w.startH2Async(t.stream)
		return
	}
	w.spawned++
	switch {
	case t.ws != nil:
		wsSpilledDeliveries.Add(1)
		w.handlers.run(t.ws.asyncDeliveryRunner())
	default:
		w.handlers.run(t.conn.h1AsyncRunner())
	}
}
