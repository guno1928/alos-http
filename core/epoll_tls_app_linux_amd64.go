//go:build linux && amd64

package core

func (c *epollConn) sealTLSAppData(dst, plain []byte) []byte {
	if len(c.heldPlain) > 0 {
		dst = c.sealHeldPlainInto(dst)
	}
	dst = c.reserveSealRoom(dst, len(plain))
	if c.tls12 != nil {
		return buildTLS12AppDataRecords(dst, c.tls12.writer, plain)
	}
	if c.appWriter.keyWornOut() {
		dst = c.renewWriteKey(dst)
	}
	return buildTLSAppDataRecords(dst, c.appWriter, plain)
}

func (c *epollConn) sealTLSAppDataParts(dst, head, body []byte) []byte {
	if len(c.heldPlain) > 0 {
		dst = c.sealHeldPlainInto(dst)
	}
	dst = c.reserveSealRoom(dst, len(head)+len(body))
	if c.tls12 != nil {
		return buildTLS12AppDataRecordsParts(dst, c.tls12.writer, head, body)
	}
	if c.appWriter.keyWornOut() {
		dst = c.renewWriteKey(dst)
	}
	return buildTLSAppDataRecordsParts(dst, c.appWriter, head, body)
}

func (c *epollConn) sealTLSResponseBody(dst, head, body []byte) []byte {
	if len(c.heldPlain) > 0 {
		dst = c.sealHeldPlainInto(dst)
	}
	if c.tls12 != nil || len(head)+len(body) <= tlsMutableSealMinBytes || !c.resp.ownsBodyBuffer(body) {
		return c.sealTLSAppDataParts(dst, head, body)
	}
	dst = c.reserveSealRoom(dst, len(head)+len(body))
	if c.appWriter.keyWornOut() {
		dst = c.renewWriteKey(dst)
	}
	return buildTLSAppDataRecordsMutableBody(dst, c.appWriter, head, body)
}

func (c *epollConn) sealTLSFrameAroundBody(dst, head, body []byte, off, n int, mutable bool) []byte {
	if len(c.heldPlain) > 0 {
		dst = c.sealHeldPlainInto(dst)
	}
	if !mutable || c.tls12 != nil || len(head) > tlsRecordAroundMaxPrefix || off < len(head) {
		return c.sealTLSAppDataParts(dst, head, body[off:off+n])
	}
	dst = c.reserveSealRoom(dst, len(head)+n)
	if c.appWriter.keyWornOut() {
		dst = c.renewWriteKey(dst)
	}
	return sealTLSRecordAround(dst, c.appWriter, head, body, off, n)
}

const (
	tlsSealBatchRecords    = 3
	tlsFirstSealRecords    = 1
	tlsOneShotBodyRecords  = 3
	tlsMutableSealMinBytes = 2 * (MaxRecordPayload - 1)
)

func (c *epollConn) tlsRecordsPayload(records int) int {
	if c.tls12 != nil {
		return records * MaxRecordPayload
	}
	return records * (MaxRecordPayload - 1)
}

func (c *epollConn) tlsSealBatch() int {
	return c.tlsRecordsPayload(tlsSealBatchRecords)
}

func (c *epollConn) tlsFirstSeal() int {
	return c.tlsRecordsPayload(tlsFirstSealRecords)
}

func (c *epollConn) tlsOneShotBodyMax() int {
	return c.tlsRecordsPayload(tlsOneShotBodyRecords)
}

func (c *epollConn) renewWriteKey(dst []byte) []byte {
	dst, renewed := appendKeyUpdateRecord(dst, c.appWriter)
	if !renewed {
		c.closeAfter = true
	}
	return dst
}

func (c *epollConn) sealsH2Output() bool { return c.tls && !c.inTLSFrameDrain }

func (c *epollConn) emitH2(frames []byte) {
	if c.sealsH2Output() {
		c.writeBuf = c.sealTLSAppData(c.writeBuf, frames)
		return
	}
	c.writeBuf = append(c.writeBuf, frames...)
}

func (c *epollConn) epollTLSEncryptResponse(srv *Server, plain []byte) {
	c.writeBuf = c.sealTLSAppData(c.writeBuf, plain)
}

func (c *epollConn) epollTLSApplicationH2(srv *Server) int {
	if c.h2.bodyBacklog && !c.bodyPaused {
		c.h2.bodyBacklog = false
		if act := c.epollTLSH2Drain(srv); act == epollActionCloseAfterFlush {
			return act
		}
	}
	for {
		if c.bodyPaused {
			return epollActionNeedRead
		}
		action, gotData := c.epollTLSDecryptToApp(srv)
		if action == epollActionNeedRead || action == epollActionCloseAfterFlush {
			if act := c.epollTLSH2Drain(srv); act == epollActionCloseAfterFlush {
				return act
			}
			return action
		}
		if !gotData {
			return epollActionNeedRead
		}
		if act := c.epollTLSH2Drain(srv); act == epollActionCloseAfterFlush {
			return act
		}
	}
}

func (c *epollConn) epollTLSH2Drain(srv *Server) int {
	if c.appBufOff >= len(c.appBuf) && len(c.appBuf) == 0 {
		return epollTLSContinue
	}
	savedWrite := c.writeBuf
	c.writeBuf = c.plainBuf[:0]
	c.inTLSFrameDrain = true
	c.h2.sealedBacklog = len(savedWrite) - c.writeSent
	action := c.epollProcessH2FramesTLS(srv)
	c.h2.sealedBacklog = 0
	c.inTLSFrameDrain = false
	plain := c.writeBuf
	c.plainBuf = plain[:0]
	c.writeBuf = savedWrite
	if len(plain) > 0 {
		c.epollTLSEncryptResponse(srv, plain)
	}
	if c.appBufOff > 0 {
		c.compactApp(c.appBufOff)
		c.appBufOff = 0
		c.h2.appBufOff = 0
	}
	if action == epollActionCloseAfterFlush {
		return epollActionCloseAfterFlush
	}
	return epollTLSContinue
}
