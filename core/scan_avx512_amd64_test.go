//go:build linux && amd64

package core

import (
	"bytes"
	"math/rand/v2"
	"strconv"
	"testing"
	"unsafe"
)

const scanTestMax = 330

func scanSample(rng *rand.Rand, dst []byte) {
	const common = "abcXYZ019-_: \t\r\n\"/;=é\x7f\x00"
	for i := range dst {
		switch rng.IntN(12) {
		case 0:
			dst[i] = byte(rng.Uint32())
		case 1:
			dst[i] = common[rng.IntN(len(common))]
		default:
			dst[i] = 'a' + byte(rng.IntN(26))
		}
	}
}

func checkScanners(t *testing.T, p []byte) {
	t.Helper()
	first, n := unsafe.SliceData(p), len(p)
	want := firstH1SpecialSWAR(p)
	wantSpecial, wantName := h1HeaderLineSWAR(p)
	if hasAVX2 {
		if got := firstH1SpecialAVX2(first, n); got != want {
			t.Fatalf("AVX2 special %d, want %d in %q", got, want, p)
		}
		if n >= avx2ScanMinLen {
			if special, name := h1HeaderLineAVX2(first, n); special != wantSpecial || name != wantName {
				t.Fatalf("AVX2 line %d %d, want %d %d in %q", special, name, wantSpecial, wantName, p)
			}
		}
	}
	if hasAVX512 {
		if got := firstH1SpecialAVX512(first, n); got != want {
			t.Fatalf("AVX-512 special %d, want %d in %q", got, want, p)
		}
		if special, name := h1HeaderLineAVX512(first, n); special != wantSpecial || name != wantName {
			t.Fatalf("AVX-512 line %d %d, want %d %d in %q", special, name, wantSpecial, wantName, p)
		}
	}
	if hasAVX2 && hasAVX512 && n >= 2 && n <= h1BlockMaxBytes {
		var narrow, wide h1BlockIndexOut
		narrowOK, wideOK := h1BlockIndexAVX2(first, n, &narrow), h1BlockIndexAVX512(first, n, &wide)
		if narrowOK != wideOK || (narrowOK && narrow != wide) {
			t.Fatalf("block index differs: AVX2 %v, AVX-512 %v for %q", narrowOK, wideOK, p)
		}
	}
	if hasAVX512 {
		prefix := asciiPrefixAVX512(first, n)
		if prefix > n || bytes.IndexFunc(p[:prefix], func(r rune) bool { return r >= 0x80 }) >= 0 {
			t.Fatalf("ASCII prefix %d of %d is wrong in %q", prefix, n, p)
		}
		if isASCII := bytes.IndexFunc(p, func(r rune) bool { return r >= 0x80 }) < 0; isASCII != (prefix == n) {
			t.Fatalf("ASCII prefix %d of %d, all ASCII: %v", prefix, n, isASCII)
		}
	}
}

func checkMasking(t *testing.T, p []byte, key [4]byte) {
	t.Helper()
	original := bytes.Clone(p)
	want := bytes.Clone(p)
	maskXORSWAR(want, key)
	if hasAVX512 {
		maskXORAVX512(unsafe.SliceData(p), len(p), wsMaskWord(key))
		if !bytes.Equal(p, want) {
			t.Fatalf("AVX-512 mask of %d bytes is wrong", len(p))
		}
		copy(p, original)
	}
	if hasAVX2 {
		maskXORAVX2(unsafe.SliceData(p), len(p)&^(wsMaskSIMDBlock-1), wsMaskWord(key))
		if bulk := len(p) &^ (wsMaskSIMDBlock - 1); !bytes.Equal(p[:bulk], want[:bulk]) || !bytes.Equal(p[bulk:], original[bulk:]) {
			t.Fatalf("AVX2 mask of %d bytes is wrong", len(p))
		}
	}
}

func TestVectorScannersMatchPlainGoAtEveryLength(t *testing.T) {
	region := guardedBuffer(t, scanTestMax)
	rng := rand.New(rand.NewPCG(3, 4))
	for n := 0; n <= scanTestMax; n++ {
		for range 40 {
			for _, p := range [][]byte{region[:n], region[len(region)-n:]} {
				scanSample(rng, p)
				if n >= 2 && rng.IntN(2) == 0 {
					copy(p[n-2:], "\r\n")
				}
				checkScanners(t, p)
				checkMasking(t, p, [4]byte{1, 2, 4, byte(n)})
			}
		}
	}
}

func FuzzVectorScanners(f *testing.F) {
	f.Add([]byte("Host: example.com\r\nAccept: */*\r\n"))
	f.Add([]byte(""))
	f.Add(bytes.Repeat([]byte("Cookie: a=b\r\n"), 40))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkScanners(t, data)
		checkMasking(t, data, [4]byte{9, 8, 7, 6})
	})
}

func BenchmarkVectorScanners(b *testing.B) {
	key := wsMaskWord([4]byte{1, 2, 3, 4})
	for _, n := range []int{24, 64, 200, 600, 4096} {
		block := bytes.Repeat([]byte("X-Fill-Name: value-value-value-value-value\r\n"), n/44+1)[:n]
		copy(block[n-2:], "\r\n")
		line := bytes.Repeat([]byte("a"), n)
		var out h1BlockIndexOut
		run := func(name string, f func()) {
			b.Run(name+"/"+strconv.Itoa(n), func(b *testing.B) {
				for b.Loop() {
					f()
				}
			})
		}
		run("line/swar", func() { h1HeaderLineSWAR(line) })
		if n >= avx2ScanMinLen {
			run("line/avx2", func() { h1HeaderLineAVX2(&line[0], n) })
		}
		run("line/avx512", func() { h1HeaderLineAVX512(&line[0], n) })
		if n <= h1BlockMaxBytes {
			run("block/avx2", func() { h1BlockIndexAVX2(&block[0], n, &out) })
			run("block/avx512", func() { h1BlockIndexAVX512(&block[0], n, &out) })
		}
		run("mask/swar", func() { maskXORSWAR(line, [4]byte{1, 2, 3, 4}) })
		run("mask/avx2", func() { maskXORAVX2(&line[0], n&^31, key); maskXORSWAR(line[n&^31:], [4]byte{1, 2, 3, 4}) })
		run("mask/avx512", func() { maskXORAVX512(&line[0], n, key) })
	}
}
