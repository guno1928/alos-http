//go:build linux && amd64

package core

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

func Test_GCR_g3b_2_WSPingEverySecondIsClosedAfter101(t *testing.T) {
	client, peer := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
	ws := &WSConn{readTimeout: time.Second, writeTimeout: time.Second, MaxMessageSize: 1 << 20}
	ws.attachConn(client)
	for i := 1; i <= 120; i++ {
		ws.lastPing.Store(turbo.UnixNano() - int64(time.Second))
		ws.pingWindowStart.Add(-int64(time.Second))
		if err := ws.handlePing(nil); err != nil {
			t.Fatalf("ping %d (one per second, far below 100 per 10 s) rejected: %v", i, err)
		}
	}
}
