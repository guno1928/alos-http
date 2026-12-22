//go:build linux && amd64

package core

import "slices"

const h2TrackedResets = 16

type h2ClosedStreams struct {
	resetByUs  [h2TrackedResets]uint32
	resets     int
	skippedIDs bool
}

func (s *h2ClosedStreams) noteReset(streamID uint32) {
	s.resetByUs[s.resets%h2TrackedResets] = streamID
	s.resets++
}

func (s *h2ClosedStreams) mayStillReceive(streamID uint32) bool {
	return s.resets > h2TrackedResets || slices.Contains(s.resetByUs[:s.resets], streamID)
}

func (st *tlsWorkerH2State) isIdleStream(streamID uint32) bool {
	return streamID%2 == 0 || streamID > st.highestStreamID
}

func (c *epollConn) failH2(errCode uint32) bool {
	c.writeBuf = appendH2GoAwayFrame(c.writeBuf, c.h2.lastStreamID, errCode)
	return true
}

func (c *epollConn) writeH2Reset(streamID, errCode uint32) {
	c.h2.closed.noteReset(streamID)
	c.writeBuf = appendH2RSTStreamFrame(c.writeBuf, streamID, errCode)
}

func (c *epollConn) h2DataOnInactiveStream(streamID uint32) bool {
	st := &c.h2
	switch {
	case st.isIdleStream(streamID):
		return c.failH2(H2ErrProtocol)
	case st.closed.mayStillReceive(streamID):
		return false
	case c.h2StreamAwaitingResponse(streamID):
		return c.resetH2Stream(streamID, H2ErrStreamClosed)
	}
	return c.failH2(H2ErrStreamClosed)
}

func (c *epollConn) h2HeadersOnInactiveStream(streamID uint32, headerBlock []byte, endStream bool) bool {
	st := &c.h2
	switch {
	case st.closed.mayStillReceive(streamID):
		if !endStream {
			return c.failH2(H2ErrProtocol)
		}
		return c.discardH2ClosedStreamHeaders(headerBlock)
	case c.h2StreamAwaitingResponse(streamID):
		return c.resetH2Stream(streamID, H2ErrStreamClosed)
	case st.closed.skippedIDs:
		return c.failH2(H2ErrProtocol)
	}
	return c.failH2(H2ErrStreamClosed)
}

func h2PriorityDependsOn(payload []byte, streamID uint32) bool {
	dependency := (uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])) & 0x7fffffff
	return dependency == streamID
}
