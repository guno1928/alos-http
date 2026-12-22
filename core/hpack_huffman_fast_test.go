//go:build linux && amd64

package core

import (
	"bytes"
	"testing"
)

func decodeHuffmanBitwise(src []byte) (string, bool) {
	var out []byte
	var code uint32
	var length uint8
	onlyOnes := true
	for _, b := range src {
		for bit := 7; bit >= 0; bit-- {
			value := uint32(b>>bit) & 1
			code, length = code<<1|value, length+1
			onlyOnes = onlyOnes && value == 1
			if length > hpackHuffmanMaxCodeBits {
				return "", false
			}
			for symbol := range 256 {
				if huffmanCodes[symbol].bits == length && huffmanCodes[symbol].code == code {
					out = append(out, byte(symbol))
					code, length, onlyOnes = 0, 0, true
					break
				}
			}
		}
	}
	return string(out), length <= 7 && onlyOnes
}

func checkHuffmanDecode(t *testing.T, src []byte) {
	t.Helper()
	want, wantOK := decodeHuffmanBitwise(src)
	got, ok := hpackHuffmanDecode(src)
	if ok != wantOK || (ok && got != want) {
		t.Fatalf("decode %x = %q %v, bit by bit gives %q %v", src, got, ok, want, wantOK)
	}
}

func FuzzHuffmanDecode(f *testing.F) {
	for _, text := range []string{"", "a", "0", "www.example.com", "text/html,application/xhtml+xml;q=0.9", "Mon, 21 Oct 2013 20:13:21 GMT", "\x00\x01\xff\xfe\n\r", "~~~~{}|^", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		f.Add([]byte(text))
		f.Add(hpackHuffmanAppend(nil, text))
	}
	f.Add(bytes.Repeat([]byte{0xff}, 9))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkHuffmanDecode(t, data)
		coded := hpackHuffmanAppend(nil, string(data))
		if got, ok := hpackHuffmanDecode(coded); !ok || got != string(data) {
			t.Fatalf("round trip of %q gave %q %v", data, got, ok)
		}
		prefix := []byte("kept")
		if got, ok := hpackHuffmanDecodeInto(prefix, coded); !ok || string(got) != "kept"+string(data) {
			t.Fatalf("append of %q gave %q %v", data, got, ok)
		}
	})
}

func BenchmarkHuffmanDecodeLengths(b *testing.B) {
	for _, text := range []string{"gzip, br", "session=8f14e45fceea167a5a36dedd4bea2543", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"} {
		coded := hpackHuffmanAppend(nil, text)
		buf := make([]byte, 0, 256)
		b.Run(text[:7], func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := hpackHuffmanDecodeInto(buf[:0], coded); !ok {
					b.Fatal("decode failed")
				}
			}
		})
	}
}
