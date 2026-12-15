//go:build linux && amd64 && !race

package core

import (
	"io"
	"testing"
	"time"
)

func staleStreamSlots(srv *Server) (stale, total int) {
	srv.wakersMu.Lock()
	defer srv.wakersMu.Unlock()
	for w := range srv.wakers {
		ew, ok := w.(*epollWorker)
		if !ok {
			continue
		}
		for _, s := range ew.pool.slabs {
			for i := range s.conns {
				c := &s.conns[i]
				total++
				if c.fd < 0 && c.h1Stream != nil {
					stale++
				}
			}
		}
	}
	return stale, total
}

func Test_GCR_a4_4_HijackAfterStreamHeaderLeavesStaleH1StreamInRecycledSlot(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/hj", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, [][2]string{{"content-length", "1"}}, "text/plain")
			_ = sw.WriteChunk([]byte("x"))
			resp.SetStreamer(sw)
			if conn := req.HijackConn(); conn != nil {
				_ = conn.Close()
			}
		})
	}})
	c := ts.dial(t)
	if _, err := io.WriteString(c, "GET /hj HTTP/1.1\r\nHost: "+ts.domain+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, c)
	time.Sleep(150 * time.Millisecond)
	stale, total := staleStreamSlots(ts.srv)
	if stale != 0 {
		t.Fatalf("%d of %d pooled connection slots still point at a released h1 stream writer (c.h1Stream not cleared on the connTakenOver branch)", stale, total)
	}
}
