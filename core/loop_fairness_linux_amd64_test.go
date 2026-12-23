//go:build linux && amd64

package core

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/guno1928/turbo"
	"golang.org/x/sys/unix"
)

const (
	fairnessHogs        = 8
	fairnessVisits      = 20
	fairnessVisitMax    = 400 * time.Millisecond
	fairnessCeiling     = 10 * time.Second
	fairnessBotStreams  = 100
	fairnessVisitorID   = 1001
	fairnessSpinners    = 4
	fairnessPendingRead = 1 << 20
)

func h2Greeting() []byte {
	return append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0, 0, 0, 4, 0, 0, 0, 0, 0)
}

func hogWithWindowUpdates(t *testing.T, ts *testServer, sent *atomic.Int64) {
	t.Helper()
	c, err := tls.Dial("tcp4", ts.addr, ts.tlsConfig("h2"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := c.Write(h2Greeting()); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, c)
	updates := bytes.Repeat([]byte{0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 5000)
	go func() {
		for {
			n, err := c.Write(updates)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
}

func TestConnThatNeverStopsSendingDoesNotHoldTheLoop(t *testing.T) {
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: newInlineSafetyApp().routes})
	var sent atomic.Int64
	for range fairnessHogs {
		hogWithWindowUpdates(t, ts, &sent)
	}
	inlineSafetyAwait(t, "the hogs to send", func() bool { return sent.Load() > fairnessPendingRead })
	for i := range fairnessVisits {
		start := MonotonicNanotime()
		if status, body := inlineSafetyDial(t, ts).get(t, "/fast"); status != 200 || body != "fast" {
			t.Fatalf("visit %d: %d %q", i, status, body)
		}
		if took := monotonicSince(start); took > fairnessVisitMax {
			t.Fatalf("visit %d took %v while other connections kept sending", i, took)
		}
	}
}

func TestReadTurnEndsAndResumesWithoutLosingInput(t *testing.T) {
	w := newWorkerForBackendTest(t)
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fds[1]) })
	for _, size := range []int{unix.SO_SNDBUF, unix.SO_RCVBUF} {
		_ = unix.SetsockoptInt(fds[1], unix.SOL_SOCKET, size, 8<<20)
	}
	c := w.pool.get()
	w.maxPendingWrite = fairnessPendingRead
	c.worker, c.fd, c.protocol, c.lingering = w, fds[0], plainConnProtoUnknown, false
	for fds[0] >= len(w.conns) {
		w.conns = append(w.conns, nil)
	}
	w.conns[fds[0]] = c
	updates := bytes.Repeat([]byte{0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 4000)
	written, _ := unix.Write(fds[1], h2Greeting())
	for {
		n, err := unix.Write(fds[1], updates)
		if err != nil || n == 0 {
			break
		}
		written += n
	}
	if written < readRoundsPerTurn*epollReadScratchCap*2 {
		t.Skipf("the socket only took %d bytes", written)
	}
	w.readable(c, false)
	if !c.readDeferred || len(w.deferredReads) != 1 {
		left, _ := unix.IoctlGetInt(fds[1], unix.TIOCOUTQ)
		t.Fatalf("one turn read everything: deferred=%v queue=%d fd=%d written=%d left=%d", c.readDeferred, len(w.deferredReads), c.fd, written, left)
	}
	if c.readScratch {
		t.Fatal("a waiting connection kept the loop's shared read buffer")
	}
	before, _ := unix.IoctlGetInt(fds[1], unix.TIOCOUTQ)
	w.readable(c, false)
	if after, _ := unix.IoctlGetInt(fds[1], unix.TIOCOUTQ); len(w.deferredReads) != 1 || after != before {
		t.Fatalf("a new event gave a waiting connection another turn: queue=%d unread %d -> %d", len(w.deferredReads), before, after)
	}
	turns := 1
	for ; len(w.deferredReads) > 0 && turns < 1000; turns++ {
		w.resumeDeferredReads()
	}
	if left, _ := unix.IoctlGetInt(fds[1], unix.TIOCOUTQ); c.fd < 0 || left != 0 {
		t.Fatalf("fd=%d, %d bytes left unread after %d turns", c.fd, left, turns)
	}
	if turns < 3 {
		t.Fatalf("%d bytes were read in %d turns", written, turns)
	}
}

func TestAcceptTurnFollowsTheRestOfThePass(t *testing.T) {
	now := MonotonicNanotime()
	short := acceptTurnEnd(now) - now
	if short < int64(acceptTurnMin) || short > int64(acceptTurnMin)+int64(50*time.Millisecond) {
		t.Fatalf("accept turn after an empty pass: %v", time.Duration(short))
	}
	now = MonotonicNanotime()
	long := acceptTurnEnd(now-int64(4*time.Second)) - now
	if long < int64(time.Second) || long > int64(1500*time.Millisecond) {
		t.Fatalf("accept turn after a 4s pass: %v, want about a quarter", time.Duration(long))
	}
}

func TestAcceptLoopStopsAtItsTurnAndLeavesTheRestQueued(t *testing.T) {
	const visitors = 12
	w := newWorkerForBackendTest(t)
	w.headerTO = int64(time.Minute)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	w.listenerFD = int(f.Fd())
	if err := unix.SetNonblock(w.listenerFD, true); err != nil {
		t.Fatal(err)
	}
	for range visitors {
		c, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
	w.acceptLoop(0)
	if w.acceptedConns != 1 {
		t.Fatalf("accepted %d connections in a turn that was already over, want 1", w.acceptedConns)
	}
	w.acceptLoop(MonotonicNanotime() + int64(time.Second))
	if w.acceptedConns != visitors {
		t.Fatalf("accepted %d of %d", w.acceptedConns, visitors)
	}
}

func TestListenBacklogIsAsLargeAsTheKernelAllows(t *testing.T) {
	raw, err := os.ReadFile("/proc/sys/net/core/somaxconn")
	if err != nil {
		t.Skip(err)
	}
	kernelMax, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	ts := newTestServer(t, testServerOptions{Routes: newInlineSafetyApp().routes})
	_, port, _ := net.SplitHostPort(ts.addr)
	want := min(500_000, kernelMax)
	if got := listenBacklogOf(t, port); got != want {
		t.Fatalf("listen backlog %d, want %d", got, want)
	}
}

func listenBacklogOf(t *testing.T, port string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	for _, e := range entries {
		fd, _ := strconv.Atoi(e.Name())
		listening, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
		if err != nil || listening == 0 {
			continue
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			continue
		}
		in4, ok := sa.(*unix.SockaddrInet4)
		if !ok || strconv.Itoa(in4.Port) != port {
			continue
		}
		info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			t.Fatal(err)
		}
		return int(info.Sacked)
	}
	t.Fatal("listening socket not found")
	return 0
}

func fairnessQueueStreams(w *epollWorker, c *epollConn, rec *b2Recorder, first, count uint32) {
	for id := first; id < first+count; id++ {
		s := StreamPool.Get().(*H2Stream)
		s.Reset()
		s.ID, s.conn = id, c
		s.req.Reset()
		s.resp.Reset()
		s.req.StreamID = id
		s.req.Method, s.req.Path = "GET", "/fair"
		if !w.queueH2Inline(s) {
			panic("stream was not queued on the loop")
		}
		s.handler = func(req *Request, resp *Response) { rec.record(req.StreamID) }
	}
}

func fairnessWorker(t *testing.T) (*epollWorker, *epollConn, *epollConn) {
	t.Helper()
	w, bot := newB2Worker(t)
	w.inlineAll = true
	w.server.Router.GET("/fair", func(*Request, *Response) {})
	visitor := w.pool.get()
	visitor.worker = w
	return w, bot, visitor
}

func assertQueueEmpty(t *testing.T, w *epollWorker, conns ...*epollConn) {
	t.Helper()
	if w.inlineQueued() != 0 || w.inlineWaiting != 0 {
		t.Fatalf("queued=%d waiting=%d after the queue drained", w.inlineQueued(), w.inlineWaiting)
	}
	for i, c := range conns {
		if c.h2.inlineTurns != 0 || len(c.h2.inlineWaiting) != 0 || c.h2.inlineNext != 0 {
			t.Fatalf("conn %d kept turns=%d waiting=%d next=%d", i, c.h2.inlineTurns, len(c.h2.inlineWaiting), c.h2.inlineNext)
		}
	}
}

func TestVisitorIsNotQueuedBehindEveryRequestOfABot(t *testing.T) {
	w, bot, visitor := fairnessWorker(t)
	rec := &b2Recorder{}
	fairnessQueueStreams(w, bot, rec, 1, fairnessBotStreams)
	fairnessQueueStreams(w, visitor, rec, fairnessVisitorID, 1)
	if w.inlineQueued() != fairnessBotStreams+1 {
		t.Fatalf("%d queued, want %d", w.inlineQueued(), fairnessBotStreams+1)
	}
	b2LongPass(w)
	b2RunQueue(t, w)
	got := rec.snapshot()
	if len(got) != fairnessBotStreams+1 {
		t.Fatalf("%d handlers ran, want %d", len(got), fairnessBotStreams+1)
	}
	if at := slices.Index(got, fairnessVisitorID); at > h2InlineTurnStreams {
		t.Fatalf("the visitor ran after %d requests of the bot", at)
	}
	bots := slices.DeleteFunc(got, func(id uint32) bool { return id == fairnessVisitorID })
	if !slices.IsSorted(bots) {
		t.Fatalf("one connection's requests ran out of order: %v", bots)
	}
	assertQueueEmpty(t, w, bot, visitor)
}

func TestWaitingStreamsSurviveCarryAndSpill(t *testing.T) {
	w, bot, visitor := fairnessWorker(t)
	rec := &b2Recorder{}
	fairnessQueueStreams(w, bot, rec, 1, fairnessBotStreams)
	b2PassDeadline(w)
	b2RunQueue(t, w)
	if !w.inlineCarried || w.inlineQueued() != fairnessBotStreams {
		t.Fatalf("carried=%v queued=%d", w.inlineCarried, w.inlineQueued())
	}
	fairnessQueueStreams(w, visitor, rec, fairnessVisitorID, 1)
	b2PassSpillWindow(w)
	w.inlineSpillAt = turbo.Now() + int64(b2SpillWait)
	first := w.inlineQ[w.inlineHead].stream
	first.handler = func(req *Request, resp *Response) {
		rec.record(req.StreamID)
		w.inlineSpillAt = turbo.Now() - b2DeadlinePassed
		w.handlerCost = int64(b2SpillWait)
	}
	b2RunQueue(t, w)
	got := b2WaitRecorded(t, rec, fairnessBotStreams+1)
	slices.Sort(got)
	if len(slices.Compact(got)) != fairnessBotStreams+1 {
		t.Fatalf("%d different requests ran, want %d", len(slices.Compact(got)), fairnessBotStreams+1)
	}
	assertQueueEmpty(t, w, bot, visitor)
}

func TestRequestsThatKeepComingDoNotExtendTheInlineTurn(t *testing.T) {
	const alwaysQueued, giveUpAfter = 20, 5000
	w, bot, _ := fairnessWorker(t)
	rec := &b2Recorder{}
	ran := 0
	var requeue func(req *Request, resp *Response)
	requeue = func(req *Request, resp *Response) {
		if ran++; ran < giveUpAfter {
			b2QueueStreams(w, bot, rec, 1, 1, nil)
			w.inlineQ[len(w.inlineQ)-1].stream.handler = requeue
		}
	}
	b2QueueStreams(w, bot, rec, 1, alwaysQueued, nil)
	for _, task := range w.inlineQ {
		task.stream.handler = requeue
	}
	w.startInlineBudget()
	w.inlineSpillAt = turbo.Now() + int64(b2SpillWait)
	first := w.inlineQ[0].stream
	first.handler = func(req *Request, resp *Response) {
		requeue(req, resp)
		w.inlineSpillAt = turbo.Now() - b2DeadlinePassed
		w.inlineDeadline = w.inlineSpillAt
		w.handlerCost = 1
	}
	b2RunQueue(t, w)
	if ran > 2*alwaysQueued {
		t.Fatalf("%d requests ran after the turn was over, want at most the %d that were queued", ran, alwaysQueued)
	}
	if !w.inlineCarried || w.inlineQueued() != alwaysQueued || w.spawned != 0 {
		t.Fatalf("carried=%v queued=%d spawned=%d", w.inlineCarried, w.inlineQueued(), w.spawned)
	}
}

func TestWaitingListStaysSmallWhenItNeverEmpties(t *testing.T) {
	w, bot, _ := fairnessWorker(t)
	rec := &b2Recorder{}
	fairnessQueueStreams(w, bot, rec, 1, fairnessBotStreams)
	next := uint32(fairnessBotStreams + 1)
	for range 200 * fairnessBotStreams {
		w.endInlineTurn(w.inlineQ[w.inlineHead])
		w.inlineHead++
		fairnessQueueStreams(w, bot, rec, next, 1)
		next++
		if w.inlineHead > fairnessBotStreams {
			w.inlineQ = append(w.inlineQ[:0], w.inlineQ[w.inlineHead:]...)
			w.inlineHead = 0
		}
	}
	if w.inlineQueued() != fairnessBotStreams {
		t.Fatalf("%d queued, want %d", w.inlineQueued(), fairnessBotStreams)
	}
	if got := cap(bot.h2.inlineWaiting); got > 4*fairnessBotStreams {
		t.Fatalf("the waiting list grew to %d slots for %d waiting requests", got, fairnessBotStreams)
	}
	for i, want := bot.h2.inlineNext, bot.h2.inlineWaiting[bot.h2.inlineNext].ID; i < len(bot.h2.inlineWaiting); i, want = i+1, want+1 {
		if got := bot.h2.inlineWaiting[i].ID; got != want {
			t.Fatalf("waiting request %d is stream %d, want %d", i, got, want)
		}
	}
}

func TestStreamingReplyDoesNotExtendATrustPause(t *testing.T) {
	r := NewRouter()
	st := r.inlineRouteState(1)
	st.stalls.Store(trustStallsPerLoopMax * 100)
	r.noteHandOff(1, true, 1)
	if st.trustAfter.Load() != 0 {
		t.Fatal("a streaming reply paused trust because of old stalls")
	}
}

func TestTrustIsEarnedLostAndEarnedAgainAtAHigherPrice(t *testing.T) {
	c, st := &epollConn{}, &inlineRoute{}
	c.trust.reset()
	runsUntilTrusted := func() int {
		for n := 0; n <= trustedAfterRunsMax; n++ {
			if st.trusts(c) {
				return n
			}
			c.trust.observe(0)
		}
		return -1
	}
	if n := runsUntilTrusted(); n != trustedAfterFastRuns {
		t.Fatalf("trusted after %d fast runs, want %d", n, trustedAfterFastRuns)
	}
	for price := trustedAfterFastRuns * trustPenaltyGrowth; price <= trustedAfterRunsMax; price *= trustPenaltyGrowth {
		c.trust.revoke()
		if n := runsUntilTrusted(); n != price {
			t.Fatalf("trusted again after %d fast runs, want %d", n, price)
		}
	}
	c.trust.revoke()
	if n := runsUntilTrusted(); n != trustedAfterRunsMax {
		t.Fatalf("price grew past the limit: %d", n)
	}
	c.trust.reset()
	for range 400 {
		c.trust.observe(inlineSlowRun)
		for range 3 {
			c.trust.observe(0)
		}
	}
	if st.trusts(c) {
		t.Fatal("a connection with one slow request in four is trusted")
	}
	for range 400 {
		c.trust.observe(inlineSlowRun)
		for range 30 {
			c.trust.observe(0)
		}
	}
	if !st.trusts(c) {
		t.Fatal("a connection with one slow request in 31 is not trusted")
	}
	st.trustAfter.Store(turbo.UnixNano() + int64(time.Minute))
	if st.trusts(c) {
		t.Fatal("trusted while the route's trust is paused")
	}
}

func TestTooManyStallsPauseTrustForTheRoute(t *testing.T) {
	const loops = 4
	r := NewRouter()
	st := r.inlineRouteState(1)
	for i := range trustStallsPerLoopMax*loops - 1 {
		r.noteHandOff(1, false, loops)
		if st.trustAfter.Load() != 0 {
			t.Fatalf("trust paused after %d stalls on %d loops", i+1, loops)
		}
	}
	r.noteHandOff(1, false, loops)
	if st.trustAfter.Load() <= turbo.UnixNano() {
		t.Fatal("trust was not paused")
	}
}

func TestFastConnStaysOnTheLoopWhenItsRouteIsDemoted(t *testing.T) {
	for _, structural := range []bool{false, true} {
		t.Run("structural="+strconv.FormatBool(structural), func(t *testing.T) {
			ts := newTestServer(t, testServerOptions{Routes: newInlineSafetyApp().routes})
			bot := inlineSafetyDial(t, ts)
			if _, body := bot.get(t, "/where"); body != "inline:w" {
				t.Fatalf("before: %q", body)
			}
			r := ts.srv.Router
			r.markDemoted(r.inlineRouteState(handlerIdentity(r.Lookup("GET", "/where", &Request{}))), structural)
			for i := range trustedAfterFastRuns / 2 {
				if _, body := bot.get(t, "/where"); body == "inline:w" {
					t.Fatalf("request %d ran on the loop before the connection had proven itself", i)
				}
			}
			for range 3 * trustedAfterFastRuns {
				bot.get(t, "/where")
			}
			if _, body := bot.get(t, "/where"); body != "inline:w" {
				t.Fatalf("a proven fast connection still runs on goroutines: %q", body)
			}
			if _, body := inlineSafetyDial(t, ts).get(t, "/where"); body == "inline:w" {
				t.Fatal("a new connection ran on the loop although the route is demoted")
			}
		})
	}
}

func TestGoroutineStatusProbeWorksOnThisToolchain(t *testing.T) {
	goroutineProbeOnce.Do(locateGoroutineStatus)
	if goroutineStatusOffset.Load() == 0 {
		t.Fatal("the goroutine status field was not found")
	}
	if got := goroutineStatusAt(currentGoroutine(), goroutineStatusOffset.Load()); got != goroutineRunning {
		t.Fatalf("own status %d, want running", got)
	}
}

func TestLoopWaitingForCPUIsNotTakenForABlockedHandler(t *testing.T) {
	goroutineProbeOnce.Do(locateGoroutineStatus)
	previous := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	w := &epollWorker{}
	if w.waitsForCPU() {
		t.Fatal("a loop that never started waits for a CPU")
	}
	var stop atomic.Bool
	t.Cleanup(func() { stop.Store(true) })
	for range fairnessSpinners {
		go func() {
			atomic.StorePointer(&w.loopGoroutine, currentGoroutine())
			for !stop.Load() {
				runtime.Gosched()
			}
		}()
	}
	for atomic.LoadPointer(&w.loopGoroutine) == nil {
		runtime.Gosched()
	}
	if !w.waitsForCPU() {
		t.Fatal("a runnable loop was not recognised")
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var blocked unsafe.Pointer
	go func() {
		atomic.StorePointer(&blocked, currentGoroutine())
		<-release
	}()
	for atomic.LoadPointer(&blocked) == nil {
		runtime.Gosched()
	}
	loop := &epollWorker{loopGoroutine: atomic.LoadPointer(&blocked)}
	if loop.waitsForCPU() {
		t.Fatal("a blocked handler was taken for a loop waiting for a CPU")
	}
}

func TestStallIsNotReportedWhileTheLoopWaitsForCPU(t *testing.T) {
	goroutineProbeOnce.Do(locateGoroutineStatus)
	previous := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	w := newWorkerForBackendTest(t)
	var stop atomic.Bool
	t.Cleanup(func() { stop.Store(true) })
	go func() {
		atomic.StorePointer(&w.loopGoroutine, currentGoroutine())
		for !stop.Load() {
			runtime.Gosched()
		}
	}()
	for atomic.LoadPointer(&w.loopGoroutine) == nil {
		runtime.Gosched()
	}
	w.inlineRun.Store(7)
	for i := range 5 {
		if !w.checkInlineStall() {
			t.Fatalf("check %d: the watchdog gave up on a loop that only waits for a CPU", i)
		}
	}
	if w.inlineRun.Load() != 7 {
		t.Fatal("the loop was handed off although nothing blocked it")
	}
}
