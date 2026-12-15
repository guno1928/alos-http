//go:build linux && amd64 && !race

package core

import (
	"io"
	"net"
	"testing"
	"time"
)

func gcrA5StaleStreamWriters(ts *testServer) (stale int, scanned int) {
	iw := &ts.srv.inlineWatch
	iw.mu.Lock()
	defer iw.mu.Unlock()
	for _, w := range iw.workers {
		for _, c := range w.pool.free {
			scanned++
			if c.h1Stream != nil {
				stale++
			}
		}
	}
	return stale, scanned
}

func Test_GCR_a5_3_HijackAfterFlushLeavesStaleStreamWriter(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/h", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, [][2]string{{"content-length", "0"}}, "")
			_ = sw.Flush()
			time.Sleep(40 * time.Millisecond)
			if conn := req.HijackConn(); conn != nil {
				_ = conn.Close()
			}
		})
	}})
	c, err := net.Dial("tcp4", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "GET /h HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadAll(c)
	_ = c.Close()
	var stale, scanned int
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		stale, scanned = gcrA5StaleStreamWriters(ts)
		if stale > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Logf("pooled epollConn slots scanned=%d with dangling h1Stream=%d", scanned, stale)
	if stale > 0 {
		t.Errorf("a pooled epollConn still points at a released epollH1StreamWriter (h1Stream not cleared on hijack/detach)")
	}
}
