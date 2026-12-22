//go:build linux && amd64

package core

import "time"

const proxyGoneClientGraceNano = int64(3 * time.Second)

func deadlinePassed(deadline, now int64) bool {
	return deadline != 0 && now > deadline
}

func (c *epollConn) tlsHandshaking() bool {
	return c.tls && c.phase != tlsConnPhaseApplication && c.phase != tlsConnPhaseH2Native
}

func (c *epollConn) h2HeaderBlockOpen() bool {
	return c.speaksH2() && c.h2.expectContinuation != 0
}

func (c *epollConn) awaitsRestOfInput() bool {
	if c.ws != nil || c.proxyEx != nil || c.tunnelBE != nil || c.h1In != nil || c.h1Stream != nil {
		return false
	}
	return c.unparsedInput() || c.h2HeaderBlockOpen()
}

func (c *epollConn) startedInputBeforeRead() bool {
	return c.tls && len(c.appBuf) > 0 || c.h2HeaderBlockOpen()
}

func (c *epollConn) limitWaitForGoneClient() {
	if px := c.proxyEx; px != nil && !px.headersOut {
		c.deadline = deadlineFrom(proxyGoneClientGraceNano)
	}
}

func (w *epollWorker) settledDeadline(c *epollConn) int64 {
	frameCompleted := c.h2.frameCompleted
	c.h2.frameCompleted = false
	switch {
	case !c.awaitsRestOfInput():
		return w.wsQuietDeadline(c)
	case c.deadline == 0 || frameCompleted:
		return deadlineFrom(w.nextReadTimeout(c))
	}
	return c.deadline
}

func (w *epollWorker) sweepH2Streams(c *epollConn, now int64) {
	if !c.speaksH2() || c.bodyPaused {
		return
	}
	for id, stream := range c.h2.streams {
		if deadlinePassed(stream.deadline, now) {
			w.expireH2Stream(c, id)
		}
	}
	for id, in := range c.h2BodyIn {
		if in.recvWindow > 0 && deadlinePassed(in.deadline, now) {
			w.expireH2Stream(c, id)
		}
	}
	for id, stream := range c.h2.sending {
		if deadlinePassed(stream.deadline, now) {
			w.expireH2Stream(c, id)
		}
	}
	for id, sw := range c.h2Streaming {
		if deadlinePassed(sw.stallDeadline, now) {
			w.expireH2Stream(c, id)
		}
	}
}

func (w *epollWorker) expireH2Stream(c *epollConn, streamID uint32) {
	c.abandonH2Stream(streamID, errH2StreamStalled)
	c.emitH2Reset(w, streamID, H2ErrCancel)
	w.markFlush(c)
}
