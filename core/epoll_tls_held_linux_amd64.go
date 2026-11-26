//go:build linux && amd64

package core

const tlsHeldPlainMax = 8 << 10

func (c *epollConn) pipelinedInputBuffered() bool {
	return c.appBufOff < len(c.appBuf)
}

func (c *epollConn) sealOrHoldH1Plain(plain []byte, keepAlive bool) {
	if len(plain) == 0 {
		return
	}
	morePipelined := keepAlive && c.pipelinedInputBuffered()
	if len(c.heldPlain)+len(plain) > tlsHeldPlainMax || len(c.heldPlain) == 0 && !morePipelined {
		c.writeBuf = c.sealTLSAppData(c.writeBuf, plain)
		return
	}
	if c.heldPlain == nil {
		c.heldPlain = c.worker.acquireWriteBuf()
	}
	c.heldPlain = append(c.heldPlain, plain...)
	if !morePipelined {
		c.sealHeldPlain()
		return
	}
	c.worker.markFlush(c)
}

func (c *epollConn) sealHeldPlain() {
	c.writeBuf = c.sealHeldPlainInto(c.writeBuf)
}

func (c *epollConn) sealHeldPlainInto(dst []byte) []byte {
	held := c.heldPlain
	if len(held) == 0 {
		return dst
	}
	c.heldPlain = held[:0]
	return c.sealTLSAppData(dst, held)
}
