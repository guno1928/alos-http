//go:build linux && amd64

package core

import (
	"bytes"
	"math"
	"testing"
)

func Test_GCR_g3b_3_WSInflateHugeLimitPanics(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), 300)
	compressed := wsDeflate(nil, payload, 1)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("wsInflate panicked with limit=MaxInt64: %v", r)
		}
	}()
	out, status := wsInflate(compressed, math.MaxInt64)
	if status != 0 || !bytes.Equal(out, payload) {
		t.Fatalf("status=%d len=%d", status, len(out))
	}
}
