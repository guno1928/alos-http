//go:build linux && amd64

package core

const epollIdleBodyKeepCap = 4 << 10

func (c *epollConn) holdsIdleBodies() bool {
	return c.idleSettled() && (cap(c.resp.body) > epollIdleBodyKeepCap || cap(c.reqBodyCopy) > epollIdleBodyKeepCap)
}

func (c *epollConn) releaseIdleBodies() {
	c.req.Body = nil
	c.resp.body = releaseIdleBody(c.resp.body)
	c.reqBodyCopy = releaseIdleBody(c.reqBodyCopy)
}

func releaseIdleBody(b []byte) []byte {
	if cap(b) <= epollIdleBodyKeepCap {
		return b
	}
	releaseIOBuf(b)
	return nil
}
