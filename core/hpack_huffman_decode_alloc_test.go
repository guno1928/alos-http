package core

import (
	"strings"
	"testing"
)

func TestHuffmanDecodeAllocatesOnlyTheResult(t *testing.T) {
	for _, n := range []int{8, 40, hpackHuffmanStackBytes / 2, hpackHuffmanStackBytes, 2000} {
		want := strings.Repeat("ab3/", n/4)
		coded := hpackHuffmanAppend(nil, want)
		got, ok := "", false
		allocs := testing.AllocsPerRun(100, func() { got, ok = hpackHuffmanDecode(coded) })
		if !ok || got != want {
			t.Fatalf("%d bytes: decoded %q, ok %v", n, got, ok)
		}
		if allocs != 1 && !raceEnabled {
			t.Errorf("%d bytes: %v allocations, want 1", n, allocs)
		}
	}
}

func TestHuffmanDecodeRefusesBadInputAtEverySize(t *testing.T) {
	for _, n := range []int{8, hpackHuffmanStackBytes, 2000} {
		coded := append(hpackHuffmanAppend(nil, strings.Repeat("ab3/", n/4)), 0xff, 0xff, 0xff, 0xff)
		if _, ok := hpackHuffmanDecode(coded); ok {
			t.Errorf("%d bytes: accepted input that ends in EOS", n)
		}
	}
}
