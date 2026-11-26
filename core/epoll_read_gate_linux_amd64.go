//go:build linux && amd64

package core

import "sync/atomic"

const inlineReadGateDefault = 1 << 14

var inlineReadDeferrals atomic.Uint64

func (s *Server) inlineReadGateTasks() int {
	if s.inlineReadGate > 0 {
		return s.inlineReadGate
	}
	return inlineReadGateDefault
}

func (w *epollWorker) inlineBacklogged() bool {
	return len(w.inlineQ)-w.inlineHead >= w.server.inlineReadGateTasks()
}

func (w *epollWorker) deferRead(c *epollConn, peerClosed bool) {
	c.deferredHup = c.deferredHup || peerClosed
	if c.readDeferred {
		return
	}
	c.readDeferred = true
	w.deferredReads = append(w.deferredReads, c.ref())
	inlineReadDeferrals.Add(1)
}

func (w *epollWorker) resumeDeferredReads() {
	resumed := 0
	for resumed < len(w.deferredReads) && !w.inlineBacklogged() {
		ref := w.deferredReads[resumed]
		w.deferredReads[resumed] = epollConnRef{}
		resumed++
		if !ref.live() || !ref.c.readDeferred {
			continue
		}
		w.readDeferredConn(ref.c)
	}
	kept := copy(w.deferredReads, w.deferredReads[resumed:])
	clear(w.deferredReads[kept:])
	w.deferredReads = w.deferredReads[:kept]
}

func (w *epollWorker) readDeferredConn(c *epollConn) {
	defer func() {
		if r := recover(); r != nil {
			w.server.reportPanic(nil, r)
			w.closeConn(c)
		}
	}()
	peerClosed := c.deferredHup
	c.readDeferred, c.deferredHup = false, false
	w.readable(c, peerClosed)
}
