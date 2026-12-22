//go:build linux && amd64

package core

const h1BodyHandOverMin = epollReadBufCap

func (c *epollConn) reserveH1BodyRead(need, maxRead int) {
	if c.tls {
		c.reserveH1AppBody(need + MaxRecordSize)
		return
	}
	want := min(need+plainReadMinFree, max(need, maxRead))
	owned := !c.readScratch
	if owned && c.h1Off+want <= cap(c.readBuf) {
		return
	}
	if !c.h1BodyBudgeted || owned && want <= cap(c.readBuf) {
		c.compactH1ReadBuffer()
		return
	}
	target := c.reqBodyCopy[:cap(c.reqBodyCopy)]
	if len(target) < want {
		target = acquireBuf(want)
		target = target[:cap(target)]
	}
	unread := copy(target, c.readBuf[c.h1Off:c.readN])
	c.reqBodyCopy = nil
	if owned {
		c.reqBodyCopy = c.readBuf[:0]
	}
	c.readBuf, c.readScratch = target, false
	c.readN, c.h1Off = unread, 0
}

func (c *epollConn) reserveH1AppBody(want int) {
	if !c.h1BodyBudgeted || cap(c.appBuf)-c.appBufOff >= want {
		return
	}
	if cap(c.appBuf) >= want {
		c.compactAppConsumed()
		return
	}
	target := c.reqBodyCopy[:0]
	if cap(target) < want {
		target = acquireBuf(want)
	}
	target = append(target, c.appBuf[c.appBufOff:]...)
	c.reqBodyCopy = c.appBuf[:0]
	c.appBuf, c.appBufOff = target, 0
}

func (c *epollConn) handsOverH1Body(bodyLen int) bool {
	return bodyLen >= h1BodyHandOverMin && (c.tls || !c.readScratch)
}

func (c *epollConn) handOverH1Body(data []byte, headerEnd, bodyEnd int) []byte {
	rest := data[bodyEnd:]
	spare := c.reqBodyCopy
	reusable := cap(spare) <= epollBufShrinkThreshold
	if c.tls {
		next := spare[:0]
		if !reusable || cap(next) < epollIOBufCap {
			next = c.worker.acquireWriteBuf()
		}
		c.reqBodyCopy = c.appBuf[:0]
		c.appBuf, c.appBufOff = append(next, rest...), 0
		return data[headerEnd:bodyEnd]
	}
	next := spare[:cap(spare)]
	if !reusable || len(next) < epollReadBufCap {
		next = c.worker.acquireReadBuf()
	}
	if len(next) < len(rest)+plainReadMinFree {
		next = acquireBuf(len(rest) + plainReadMinFree)
		next = next[:cap(next)]
	}
	unread := copy(next, rest)
	c.reqBodyCopy = c.readBuf[:0]
	c.readBuf = next
	c.readN, c.h1Off = unread, 0
	return data[headerEnd:bodyEnd]
}
