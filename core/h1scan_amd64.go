//go:build linux && amd64

package core

import "unsafe"

const avx2ScanMinLen = 32

//go:noescape
func firstH1SpecialAVX2(p *byte, n int) int

//go:noescape
func h1HeaderLineAVX2(p *byte, n int) (special, nameEnd int)

//go:noescape
func firstH1SpecialAVX512(p *byte, n int) int

//go:noescape
func h1HeaderLineAVX512(p *byte, n int) (special, nameEnd int)

//go:noescape
func h1BlockIndexAVX512(p *byte, n int, out *h1BlockIndexOut) bool

func firstH1Special(p []byte) int {
	if hasAVX512 {
		return firstH1SpecialAVX512(unsafe.SliceData(p), len(p))
	}
	if hasAVX2 && len(p) >= avx2ScanMinLen {
		return firstH1SpecialAVX2(unsafe.SliceData(p), len(p))
	}
	return firstH1SpecialSWAR(p)
}

func h1HeaderLineSpecials(p []byte) (special, nameEnd int) {
	if hasAVX512 {
		return h1HeaderLineAVX512(unsafe.SliceData(p), len(p))
	}
	if hasAVX2 && len(p) >= avx2ScanMinLen {
		return h1HeaderLineAVX2(unsafe.SliceData(p), len(p))
	}
	return h1HeaderLineSWAR(p)
}

//go:noescape
func h1BlockIndexAVX2(p *byte, n int, out *h1BlockIndexOut) bool

func h1BlockIndex(block []byte, out *h1BlockIndexOut) bool {
	n := len(block)
	if !hasAVX2 || n < 2 || n > h1BlockMaxBytes || block[n-2] != '\r' || block[n-1] != '\n' {
		return false
	}
	if hasAVX512 {
		return h1BlockIndexAVX512(unsafe.SliceData(block), n, out)
	}
	return h1BlockIndexAVX2(unsafe.SliceData(block), n, out)
}
