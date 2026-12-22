//go:build linux && amd64

package core

import "sync/atomic"

const (
	h2HoldMinParked       = 256 << 10
	h2ServerParkedTarget  = 64 << 20
	h2LargeReply          = 64 << 10
	h2StreamPendingSmall  = 32 << 10
	h2StreamRoomyMax      = 128
	h2HeldQueueKeepAtMost = 256
)

type h2MemoryUse struct {
	parked       atomic.Int64
	roomyStreams atomic.Int32
}

func (u *h2MemoryUse) acquireRoom() bool {
	if u.roomyStreams.Add(1) > h2StreamRoomyMax {
		u.roomyStreams.Add(-1)
		return false
	}
	return true
}

func (w *epollWorker) h2Overcommitted(st *tlsWorkerH2State) bool {
	return st.parkedBytes > int64(w.maxPendingWrite) ||
		st.parkedBytes > h2HoldMinParked && w.server.h2Memory.parked.Load() > h2ServerParkedTarget
}

func (w *epollWorker) holdH2(s *H2Stream) bool {
	st := &s.conn.h2
	if s.wsTunnel || s.req.bodyStream != nil || !w.h2Overcommitted(st) {
		return false
	}
	st.held = append(st.held, s)
	return true
}

func (c *epollConn) h2RunHeld(w *epollWorker) {
	st := &c.h2
	started := 0
	for started < len(st.held) && !w.h2Overcommitted(st) {
		s := st.held[started]
		st.held[started] = nil
		started++
		if s.abandoned {
			w.pushH2Done(s)
			continue
		}
		w.startH2Handler(s, w.inlineCandidate())
	}
	if started > 0 {
		st.held = append(st.held[:0], st.held[started:]...)
		clear(st.held[len(st.held):cap(st.held)])
	}
}

func (w *epollWorker) startH2Handler(s *H2Stream, mayInline bool) {
	if mayInline && w.queueH2Inline(s) {
		return
	}
	w.startH2Async(s)
}

func (w *epollWorker) startH2Async(s *H2Stream) {
	if expected := w.server.Router.knownReplyBytes(s.handlerID); expected > 0 {
		s.park(&w.server.h2Memory.parked, &s.conn.h2, expected)
	}
	w.spawned++
	w.handlers.run(s.asyncRunner())
}

func (w *epollWorker) settleReplySize(s *H2Stream) {
	reserved := s.parkedBytes > 0
	if reserved {
		s.park(&w.server.h2Memory.parked, &s.conn.h2, 0)
	}
	if s.handlerID == 0 {
		return
	}
	size := 0
	if body := s.resp.transmittedBodyBytes(); s.resp.ownsBodyBuffer(body) {
		size = len(body)
	}
	if reserved || size >= h2LargeReply {
		w.server.Router.inlineRouteState(s.handlerID).noteReply(size)
	}
}

func (c *epollConn) h2DropHeld(w *epollWorker) {
	held := c.h2.held
	for i, s := range held {
		held[i] = nil
		w.pushH2Done(s)
	}
	if cap(held) > h2HeldQueueKeepAtMost {
		held = nil
	}
	c.h2.held = held[:0]
}

func (s *H2Stream) park(use *atomic.Int64, st *tlsWorkerH2State, bytes int) {
	delta := int64(bytes - s.parkedBytes)
	if delta == 0 {
		return
	}
	s.parkedBytes = bytes
	s.parkedOn = use
	st.parkedBytes += delta
	use.Add(delta)
}

func (s *H2Stream) unpark() {
	if s.parkedOn != nil {
		s.parkedOn.Add(-int64(s.parkedBytes))
		s.parkedOn = nil
	}
	s.parkedBytes = 0
}

func (w *epollWorker) settleLargeH2(s *H2Stream) {
	if body := s.resp.transmittedBodyBytes(); len(body) >= h2LargeReply && s.resp.ownsBodyBuffer(body) {
		w.finishH2Done(w.h2Done.Swap(nil))
	}
}
