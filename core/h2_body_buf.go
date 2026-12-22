//go:build linux && amd64

package core

import "sync"

const (
	h2BodyBufClasses  = 4
	h2BodyBufMinShift = 13
	h2BodyBufMaxCap   = 1 << (h2BodyBufMinShift + h2BodyBufClasses - 1)
	h2BodyKeepCap     = 4096
)

var h2BodyBufPools = newH2BodyBufPools()

func newH2BodyBufPools() [h2BodyBufClasses]*sync.Pool {
	var pools [h2BodyBufClasses]*sync.Pool
	for class := range pools {
		classCap := h2BodyBufClassCap(class)
		pools[class] = &sync.Pool{New: func() any { b := make([]byte, 0, classCap); return &b }}
	}
	return pools
}

func h2BodyBufClassCap(class int) int {
	return 1 << (h2BodyBufMinShift + class)
}

func h2BodyBufClassFor(n int) int {
	for class := 0; class < h2BodyBufClasses; class++ {
		if n <= h2BodyBufClassCap(class) {
			return class
		}
	}
	return -1
}

func acquireH2BodyBuf(n int) []byte {
	class := h2BodyBufClassFor(n)
	if class < 0 {
		return nil
	}
	return acquirePooledBuf(h2BodyBufPools[class])
}

func releaseH2BodyBuf(buf []byte) {
	class := h2BodyBufClassFor(cap(buf))
	if class < 0 || h2BodyBufClassCap(class) != cap(buf) {
		return
	}
	releasePooledBuf(h2BodyBufPools[class], buf, h2BodyBufMaxCap)
}

func (s *H2Stream) reserveBody(n int64) {
	if n <= h2BodyKeepCap || n <= int64(cap(s.Body)) {
		return
	}
	if n <= h2BodyBufMaxCap {
		s.Body = acquireH2BodyBuf(int(n))
		return
	}
	s.Body = largeBufs.get(int(n))
}

func (s *H2Stream) recycleBody() {
	if cap(s.Body) <= h2BodyKeepCap {
		s.Body = s.Body[:0]
		return
	}
	if cap(s.Body) > h2BodyBufMaxCap {
		largeBufs.put(s.Body)
	} else {
		releaseH2BodyBuf(s.Body)
	}
	s.Body = nil
}
