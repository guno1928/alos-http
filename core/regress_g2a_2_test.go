//go:build linux && amd64

package core

import (
	"sync/atomic"
	"testing"
)

func Test_GCR_g2a_2_BodyReaderPushAfterCloseNeverAcks(t *testing.T) {
	var acks atomic.Int32
	r := newBodyReader(func() { acks.Add(1) })
	_ = r.Close()
	before := acks.Load()
	r.push(make([]byte, 100))
	if acks.Load() == before {
		t.Fatalf("push after Close queued unacked=%d bytes but never invoked onAck", r.unacked)
	}
}
