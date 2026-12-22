//go:build linux && amd64

package core

type byteBuffer struct {
	b []byte
	r int
}

func (bb *byteBuffer) write(p []byte) {
	if bb.r > 0 && len(bb.b)+len(p) > cap(bb.b) {
		bb.compact()
	}
	bb.b = append(bb.b, p...)
}

func (bb *byteBuffer) queue(p []byte) {
	if len(bb.b)+len(p) > cap(bb.b) {
		bb.compact()
	}
	bb.b = growPooled(bb.b, p)
}

func (bb *byteBuffer) releaseLarge() {
	if len(bb.b) == 0 && cap(bb.b) >= bodyPoolMinCap {
		bb.b = recycleBodyBuf(bb.b)
	}
}

func (bb *byteBuffer) unread() []byte {
	return bb.b[bb.r:]
}

func (bb *byteBuffer) consume(n int) {
	bb.r += n
	if bb.r >= len(bb.b) {
		bb.b = bb.b[:0]
		bb.r = 0
	}
}

func (bb *byteBuffer) length() int {
	return len(bb.b) - bb.r
}

func (bb *byteBuffer) compact() {
	if bb.r == 0 {
		return
	}
	n := copy(bb.b, bb.b[bb.r:])
	bb.b = bb.b[:n]
	bb.r = 0
}
