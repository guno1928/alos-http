//go:build linux && amd64

package core

import (
	"bytes"
	"testing"
)

type g2aRng uint64

func (r *g2aRng) next() uint64 {
	x := uint64(*r)
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	*r = g2aRng(x)
	return x
}

func (r *g2aRng) intn(n int) int { return int(r.next() % uint64(n)) }

var g2aNames = []string{"Host", "host", "Connection", "Content-Length", "Expect", "Transfer-Encoding", "X-A", "Accept", "Cookie", "User-Agent", "c", "e", "t", "h", "TE", "Hos", "Hostt", "content-length", "TRANSFER-ENCODING"}
var g2aSpecialBytes = []byte{'\r', '\n', 0, 1, 0x1f, 0x7f, '\t', ' ', ':', ';', '"', 0x80, 0xff, 'a'}

func g2aLine(r *g2aRng) []byte {
	var b []byte
	b = append(b, g2aNames[r.intn(len(g2aNames))]...)
	if r.intn(40) == 0 {
		b = append(b, g2aSpecialBytes[r.intn(len(g2aSpecialBytes))])
	}
	if r.intn(60) != 0 {
		b = append(b, ':')
	}
	for n := r.intn(3); n > 0; n-- {
		b = append(b, ' ')
	}
	for n := r.intn(70); n > 0; n-- {
		if r.intn(25) == 0 {
			b = append(b, g2aSpecialBytes[r.intn(len(g2aSpecialBytes))])
		} else {
			b = append(b, byte('a'+r.intn(26)))
		}
	}
	switch r.intn(50) {
	case 0:
		b = append(b, '\n')
	case 1:
		b = append(b, '\r')
	case 2:
	default:
		b = append(b, '\r', '\n')
	}
	return b
}

func g2aReference(block []byte) (bool, rootFastState) {
	st := rootFastState{keepAlive: true, maxCount: 1 << 20}
	if len(block) < 2 || block[len(block)-2] != '\r' || block[len(block)-1] != '\n' {
		return false, st
	}
	rest := block
	for len(rest) > 0 {
		i := bytes.Index(rest, []byte("\r\n"))
		if i <= 0 {
			return false, st
		}
		line := rest[:i]
		rest = rest[i+2:]
		for _, c := range line {
			if c < 0x20 && c != '\t' || c == 0x7f {
				return false, st
			}
		}
		n := 0
		for n < len(line) && h1TokenChar[line[n]] {
			n++
		}
		if n == 0 || n >= len(line) || line[n] != ':' {
			return false, st
		}
		if !st.field(line[:n], trimOWS(line[n+1:]), false) {
			return false, st
		}
	}
	return true, st
}

func Test_GCR_g2a_6_RootFastBlockIndexDifferential(t *testing.T) {
	if !hasAVX2 {
		t.Skip("no AVX2")
	}
	r := g2aRng(0x9e3779b97f4a7c15)
	checked := 0
	for iter := 0; iter < 300000; iter++ {
		var block []byte
		for len(block) < 48+r.intn(300) {
			block = append(block, g2aLine(&r)...)
		}
		if len(block) > h1BlockMaxBytes {
			continue
		}
		want, wst := g2aReference(block)
		st := rootFastState{keepAlive: true, maxCount: 1 << 20}
		got, indexed := st.indexedFields(block)
		if !indexed {
			continue
		}
		checked++
		if got != want || got && (st.hosts != wst.hosts || st.keepAlive != wst.keepAlive) {
			t.Fatalf("iter %d asm ok=%v ref ok=%v hosts %d/%d keep %v/%v block=%q", iter, got, want, st.hosts, wst.hosts, st.keepAlive, wst.keepAlive, block)
		}
		st2 := rootFastState{keepAlive: true, maxCount: 1 << 20}
		if lf := st2.lineFields(block); lf != want {
			t.Fatalf("iter %d lineFields ok=%v ref ok=%v block=%q", iter, lf, want, block)
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d blocks were checked", checked)
	}
}

func Test_GCR_g2a_6_ScanAVX2VsSWAR(t *testing.T) {
	if !hasAVX2 {
		t.Skip("no AVX2")
	}
	r := g2aRng(0x1234567812345678)
	for iter := 0; iter < 400000; iter++ {
		n := avx2ScanMinLen + r.intn(200)
		p := make([]byte, n)
		for i := range p {
			if r.intn(30) == 0 {
				p[i] = g2aSpecialBytes[r.intn(len(g2aSpecialBytes))]
			} else {
				p[i] = byte('a' + r.intn(26))
			}
		}
		if a, b := firstH1SpecialAVX2(&p[0], len(p)), firstH1SpecialSWAR(p); a != b {
			t.Fatalf("firstH1Special avx2=%d swar=%d p=%q", a, b, p)
		}
		sa, na := h1HeaderLineAVX2(&p[0], len(p))
		sb, nb := h1HeaderLineSWAR(p)
		if sa != sb || na != nb {
			t.Fatalf("h1HeaderLine avx2=(%d,%d) swar=(%d,%d) p=%q", sa, na, sb, nb, p)
		}
		if a, b := indexCRLFCRLFSwar(p), indexCRLF4AVX2(&p[0], len(p)); a != b {
			t.Fatalf("indexCRLFCRLF swar=%d avx2=%d p=%q", a, b, p)
		}
	}
}
