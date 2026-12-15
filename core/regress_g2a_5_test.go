//go:build linux && amd64

package core

import (
	"bytes"
	"runtime"
	"testing"
)

func Test_GCR_g2a_5_MultipartHeaderLineAmplification(t *testing.T) {
	const parts = maxMultipartParts - 1
	headerBlock := bytes.Repeat([]byte("a:\r\n"), 2046)
	headerBlock = append(headerBlock, "a:"...)
	var body bytes.Buffer
	for i := 0; i < parts; i++ {
		body.WriteString("--B\r\n")
		body.Write(headerBlock)
		body.WriteString("\r\n\r\nx\r\n")
	}
	body.WriteString("--B--\r\n")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _, err := parseMultipartInMem(body.Bytes(), "B")
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatalf("a part with %d header lines was accepted (cap %d)", 2047, maxMultipartPartHeaders)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated > uint64(2*body.Len()) {
		t.Fatalf("body=%d bytes allocated=%d bytes (%.1fx)", body.Len(), allocated, float64(allocated)/float64(body.Len()))
	}
}
