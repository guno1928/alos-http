//go:build linux && amd64

package core

import "github.com/guno1928/turbo"

const (
	bodyAdmissionPollMs    = 1
	bodyPauseExpiredAt     = 1
	pausedBufShrinkDivisor = 4
)

type epollConnRef struct {
	c   *epollConn
	gen uint32
}

func (c *epollConn) ref() epollConnRef {
	return epollConnRef{c: c, gen: c.generation}
}

func (r epollConnRef) live() bool {
	return r.c.generation == r.gen && r.c.fd >= 0
}

func (c *epollConn) pauseBody(want int64) {
	if c.bodyPaused {
		return
	}
	c.bodyPaused = true
	c.bodyWant = want
	c.deadline = 0
	if c.bodyPausedAt == 0 {
		c.bodyPausedAt = turbo.UnixNano()
	}
	w := c.worker
	w.pausedBodies = append(w.pausedBodies, c.ref())
}

func (c *epollConn) shrinkPausedH1Buffers() {
	c.reqBodyCopy = shrinkEpollBuf(c.reqBodyCopy)
	c.req.Body = nil
	if c.tls {
		c.appBuf = shrinkHeldBuf(c.appBuf, len(c.appBuf), epollIOBufCap)
		return
	}
	if !c.readScratch {
		held := shrinkHeldBuf(c.readBuf, c.readN, epollReadBufCap)
		c.readBuf = held[:cap(held)]
	}
}

func shrinkHeldBuf(buf []byte, used, minCap int) []byte {
	if cap(buf) <= epollBufShrinkThreshold || used > cap(buf)/pausedBufShrinkDivisor {
		return buf
	}
	small := make([]byte, used, max(used, minCap))
	copy(small, buf[:used])
	return small
}

func (c *epollConn) bodyAdmitted() {
	c.bodyForce = false
	c.bodyPausedAt = 0
}

func (c *epollConn) resetBodyAdmission() {
	c.bodyPaused = false
	c.bodyForce = false
	c.bodyPausedAt = 0
	c.bodyWant = 0
	c.h2.bodyBacklog = false
}

func (c *epollConn) expireBodyPause() {
	if c.bodyPaused {
		c.bodyPausedAt = bodyPauseExpiredAt
	}
}

func (c *epollConn) h2CanPauseBody(current *H2Stream) bool {
	st := &c.h2
	if len(st.sending) > 0 || len(c.h2Streaming) > 0 || len(c.h2BodyIn) > 0 {
		return false
	}
	for _, stream := range st.streams {
		if stream != current && stream.bodyAdmitted > 0 {
			return false
		}
	}
	return true
}

func (c *epollConn) h2DeferBody(srv *Server, stream *H2Stream, received int) bool {
	if stream.bodyAdmitted != 0 {
		return false
	}
	n := srv.bodyAdmissionSize(stream.declaredLen, received)
	if n <= 0 {
		return false
	}
	withinBudget := srv.admitBody(n, false)
	if !withinBudget && !srv.admitBody(n, c.bodyForce || !c.h2CanPauseBody(stream)) {
		c.pauseBody(n)
		return true
	}
	c.bodyAdmitted()
	stream.bodyAdmitted = n
	stream.bodyOwner = srv
	sizeHint := int64(received)
	if limit := srv.config.MaxInFlightBodyBytes; withinBudget && limit >= 0 && n <= limit {
		sizeHint = n
	}
	stream.reserveBody(sizeHint)
	return false
}

func (c *epollConn) h1DeferBody(srv *Server, contentLength int) bool {
	if c.h1BodyAdmitted != 0 {
		return false
	}
	n := srv.bodyAdmissionSize(int64(contentLength), 0)
	if n <= 0 {
		return false
	}
	withinBudget := srv.admitBody(n, false)
	if !withinBudget {
		if !c.bodyForce {
			c.pauseBody(n)
			return true
		}
		srv.admitBody(n, true)
	}
	c.bodyAdmitted()
	c.h1BodyAdmitted = n
	c.h1BodyBudgeted = withinBudget && srv.config.MaxInFlightBodyBytes >= 0
	return false
}

func (w *epollWorker) resumePausedBodies() {
	paused := w.pausedBodies
	w.pausedBodies = w.pausedBodiesSpare[:0]
	now := turbo.UnixNano()
	srv := w.server
	maxWait := srv.bodyAdmissionMaxWait()
	stalled := srv.bodyAdmissionStalled(now)
	for i := range paused {
		p := paused[i]
		paused[i] = epollConnRef{}
		c := p.c
		if !p.live() || !c.bodyPaused {
			continue
		}
		waited := now - c.bodyPausedAt
		expired := waited >= maxWait*bodyAdmissionHardWaitScale || stalled && waited >= maxWait
		if !expired && !srv.bodyAdmissionFits(c.bodyWant) {
			w.pausedBodies = append(w.pausedBodies, p)
			continue
		}
		c.bodyPaused = false
		c.bodyForce = expired
		w.resumeBody(c)
	}
	w.pausedBodiesSpare = paused[:0]
}

func (w *epollWorker) resumeBody(c *epollConn) {
	defer func() {
		if r := recover(); r != nil {
			w.server.reportPanic(nil, r)
			w.closeConn(c)
		}
	}()
	if c.readBuf == nil && c.tls {
		c.readBuf = w.acquireReadBuf()
	}
	if c.writeBuf == nil {
		c.writeBuf = w.acquireWriteBuf()
	}
	w.serviceBuffered(c, false, false)
	c.bodyForce = false
	if c.fd < 0 || c.bodyPaused {
		return
	}
	c.bodyPausedAt = 0
	if c.deadline == 0 && c.inFlight == 0 && !c.dispatching && c.unparsedInput() {
		c.deadline = deadlineFrom(w.nextReadTimeout(c))
	}
	if c.readPending {
		w.readable(c, false)
	}
}
