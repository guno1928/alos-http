//go:build linux && amd64

package core

import (
	"time"

	"github.com/guno1928/turbo"
)

const (
	evictSampleSlots     = 64
	evictMaxSteps        = 4096
	evictMaxPerAccept    = 2
	evictMinIdleNano     = int64(time.Second)
	evictMinHalfOpenNano = int64(3 * time.Second)
	connLimitLogEvery    = int64(10 * time.Second)
)

func (w *epollWorker) makeRoomForConn(maxConns int64) bool {
	now := turbo.UnixNano()
	w.server.warnConnLimit(maxConns, now)
	for range evictMaxPerAccept {
		victim := w.longestIdleSample(now)
		if victim == nil {
			return false
		}
		w.closeConn(victim)
		if w.server.activeConns.Load() <= maxConns {
			return true
		}
	}
	return false
}

func (w *epollWorker) longestIdleSample(now int64) *epollConn {
	var victim *epollConn
	longest := int64(0)
	steps := min(len(w.conns), evictMaxSteps)
	for seen, step := 0, 0; seen < evictSampleSlots && step < steps; step++ {
		if w.evictHand >= len(w.conns) {
			w.evictHand = 0
		}
		c := w.conns[w.evictHand]
		w.evictHand++
		if c == nil || c.fd < 0 {
			continue
		}
		seen++
		if idle := w.evictableFor(c, now); idle > longest {
			victim, longest = c, idle
		}
	}
	return victim
}

func (w *epollWorker) evictableFor(c *epollConn, now int64) int64 {
	age := now - c.acceptedAt
	if c.inFlight != 0 || c.tunnelBE != nil || c.takeoverPinned || c.takeoverParked || age < evictMinIdleNano {
		return 0
	}
	if c.tlsHandshaking() || !c.tls && c.protocol == plainConnProtoUnknown {
		if age < evictMinHalfOpenNano {
			return 0
		}
		return age
	}
	if !c.idleSettled() || c.speaksH2() && !c.h2Quiescent() {
		return 0
	}
	idle := min(age, w.idleTO-(c.deadline-now))
	if idle < evictMinIdleNano {
		return 0
	}
	return idle
}

func (s *Server) warnConnLimit(maxConns, now int64) {
	last := s.connLimitLoggedAt.Load()
	if now-last < connLimitLogEvery || !s.connLimitLoggedAt.CompareAndSwap(last, now) {
		return
	}
	s.logger().Warn("connection limit reached, closing idle connections to admit new visitors", "max_conns", maxConns)
}
