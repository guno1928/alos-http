//go:build linux && amd64

package core

const (
	tlsSealTagSlack     = 16
	tlsSealRecordSlack  = tlsRecordHeaderLen + tls12ExplicitNonceLen + 1 + tlsSealTagSlack
	tlsSealFastRoom     = epollWorkerWriteBufMaxCap - tlsSealRecordSlack
	tlsSealBufSmallCap  = 64 << 10
	tlsSealBufLargeCap  = 128 << 10
	tlsSealBufSmallKeep = 64
	tlsSealBufLargeKeep = 16
	sealBufClassCount   = 2
)

type sealBufClass struct {
	size int
	keep int
}

var sealBufClasses = [sealBufClassCount]sealBufClass{
	{size: tlsSealBufSmallCap, keep: tlsSealBufSmallKeep},
	{size: tlsSealBufLargeCap, keep: tlsSealBufLargeKeep},
}

func sealBufClassFor(need int) int {
	for i := range sealBufClasses {
		if need <= sealBufClasses[i].size {
			return i
		}
	}
	return -1
}

func tlsSealRecordCount(plainLen int) int {
	const maxContent = MaxRecordPayload - 1
	return (plainLen + maxContent - 1) / maxContent
}

func tlsSealRoom(dstLen, plainLen int) int {
	return dstLen + plainLen + tlsSealRecordCount(plainLen)*tlsSealRecordSlack
}

func (c *epollConn) reserveSealRoom(dst []byte, plainLen int) []byte {
	if len(dst)+plainLen <= tlsSealFastRoom {
		return dst
	}
	return c.reserveSealRoomSlow(dst, plainLen)
}

func (c *epollConn) reserveSealRoomSlow(dst []byte, plainLen int) []byte {
	need := tlsSealRoom(len(dst), plainLen)
	if need <= cap(dst) || need <= epollWorkerWriteBufMaxCap || c.worker == nil {
		return dst
	}
	class := sealBufClassFor(need)
	if class < 0 {
		return dst
	}
	return c.worker.moveToSealBuf(dst, class)
}

func (w *epollWorker) moveToSealBuf(dst []byte, class int) []byte {
	buf := w.sealBufs[class].pop()
	if buf == nil {
		buf = make([]byte, 0, sealBufClasses[class].size)
	}
	buf = append(buf[:0], dst...)
	w.releaseWriteBuf(dst)
	return buf
}

func (w *epollWorker) releaseSealBuf(b []byte) bool {
	for i := range sealBufClasses {
		if cap(b) == sealBufClasses[i].size {
			return len(w.sealBufs[i].bufs) < sealBufClasses[i].keep && w.sealBufs[i].push(b)
		}
	}
	return false
}
