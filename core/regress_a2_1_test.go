//go:build linux && amd64 && !race

package core

import (
	"io"
	"testing"
	"time"
)

func a2StaleStreamConns(srv *Server) (stale, total int) {
	srv.wakersMu.Lock()
	defer srv.wakersMu.Unlock()
	for waker := range srv.wakers {
		w, ok := waker.(*epollWorker)
		if !ok {
			continue
		}
		for _, c := range w.pool.free {
			total++
			if c.h1Stream != nil {
				stale++
			}
		}
	}
	return stale, total
}

func Test_GCR_a2_1_H1HijackAfterFlushLeavesStaleStream(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/hj", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.Flush()
			time.Sleep(40 * time.Millisecond)
			conn := req.HijackConn()
			if conn == nil {
				return
			}
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhj"))
			_ = conn.Close()
		})
	}})
	conn := ts.dial(t)
	_ = conn.SetDeadline(wallDeadline(2 * time.Second))
	if _, err := conn.Write([]byte("GET /hj HTTP/1.1\r\nHost: harness.test\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(conn)
	_ = conn.Close()
	var stale, total int
	waitFor(t, 2*time.Second, func() bool {
		stale, total = a2StaleStreamConns(ts.srv)
		return total > 0
	})
	time.Sleep(60 * time.Millisecond)
	stale, total = a2StaleStreamConns(ts.srv)
	if stale != 0 {
		t.Fatalf("%d of %d recycled epollConn slots still point at a pooled h1 stream writer", stale, total)
	}
}

func Test_GCR_a2_2_H2EndedInFlightLeakRefusesStreams(t *testing.T) {
	const limit = 3
	ready := make(chan struct{}, limit)
	proceed := make(chan struct{})
	addr := startH2FixServer(t, func(c *Config) { c.H2MaxConcurrentStreams = limit }, func(s *Server) {
		s.Router.GET("/leak", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.Flush()
			ready <- struct{}{}
			<-proceed
		})
		s.Router.GET("/ok", func(req *Request, resp *Response) { resp.Status(200).String("ok") })
	})
	rc := h2RawDial(t, addr, nil)
	for i := 0; i < limit; i++ {
		id := uint32(2*i + 1)
		h2FixGet(rc, id, "/leak")
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatalf("handler %d never started", i)
		}
		time.Sleep(40 * time.Millisecond)
		rc.write(H2FrameRSTStream, 0, id, rstPayload(H2ErrCancel))
		time.Sleep(40 * time.Millisecond)
		proceed <- struct{}{}
		time.Sleep(40 * time.Millisecond)
	}
	okID := uint32(2*limit + 1)
	h2FixGet(rc, okID, "/ok")
	f, err := rc.awaitStreamOutcome(okID)
	if err != nil {
		t.Fatalf("awaiting /ok: %v", err)
	}
	if f.typ != H2FrameHeaders {
		t.Fatalf("a connection with no live streams refused a new stream: frame type %d payload %x", f.typ, f.payload)
	}
}
