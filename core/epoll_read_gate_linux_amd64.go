//go:build linux && amd64

package core

import (
	"sync/atomic"
	"time"
)

const (
	inlineReadGateDefault = 1 << 14
	readRoundsPerTurn     = 4
	deferredReadBudget    = time.Millisecond
	acceptTurnMin         = 250 * time.Microsecond
	acceptTurnShare       = 4
)

var inlineReadDeferrals atomic.Uint64

func (s *Server) inlineReadGateTasks() int {
	if s.inlineReadGate > 0 {
		return s.inlineReadGate
	}
	return inlineReadGateDefault
}

func acceptTurnEnd(turnStart int64) int64 {
	now := MonotonicNanotime()
	return now + max((now-turnStart)/acceptTurnShare, int64(acceptTurnMin))
}

func (w *epollWorker) inlineBacklogged() bool {
	return w.inlineQueued() >= w.server.inlineReadGateTasks()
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
	resumed, waiting := 0, len(w.deferredReads)
	stopAt := MonotonicNanotime() + int64(deferredReadBudget)
	for resumed < waiting && !w.inlineBacklogged() && (resumed == 0 || MonotonicNanotime() < stopAt) {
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
