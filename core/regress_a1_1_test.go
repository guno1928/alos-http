//go:build linux && amd64 && !race

package core

import (
	"bufio"
	"io"
	"testing"
	"time"
)

func Test_GCR_a1_1_StaleStreamerAfterKeepAlive(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/stream", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			if sw == nil {
				resp.Status(500).String("no stream writer")
				return
			}
			_ = sw.WriteHeader(200, nil, "text/plain")
			resp.SetStreamer(sw)
			_ = sw.WriteChunk([]byte("x"))
			_ = sw.Close()
		})
		r.GET("/probe", func(req *Request, resp *Response) {
			if resp.Streamer() != nil {
				resp.String("stale")
				return
			}
			resp.String("clean")
		})
	}})
	c := ts.dial(t)
	br := bufio.NewReader(c)
	_, _ = io.WriteString(c, "GET /stream HTTP/1.1\r\nHost: h\r\n\r\n")
	readH1Response(t, br, "GET")
	_, _ = io.WriteString(c, "GET /probe HTTP/1.1\r\nHost: h\r\n\r\n")
	_, body := readH1Response(t, br, "GET")
	if string(body) != "clean" {
		t.Fatalf("resp.Streamer() on the next keep-alive request = %q, want clean", body)
	}
}

func Test_GCR_a1_1_HijackLeavesDanglingH1Stream(t *testing.T) {
	captured := make(chan *epollConn, 1)
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/h", func(req *Request, resp *Response) {
			c, _ := req.swFactory.(*epollConn)
			sw := resp.EnsureStreamWriter()
			if sw == nil || c == nil {
				resp.Status(500).String("setup")
				return
			}
			_ = sw.WriteHeader(200, nil, "text/plain")
			_ = sw.Flush()
			conn := req.HijackConn()
			if conn == nil {
				resp.Status(500).String("hijack")
				return
			}
			captured <- c
			_ = conn.Close()
		})
	}})
	cl := ts.dial(t)
	_, _ = io.WriteString(cl, "GET /h HTTP/1.1\r\nHost: h\r\n\r\n")
	var c *epollConn
	select {
	case c = <-captured:
	case <-time.After(2 * time.Second):
		t.Fatal("handler never hijacked")
	}
	waitFor(t, 2*time.Second, func() bool {
		return c.fd < 0 && c.inFlight == 0 && !c.dispatching && !c.takeoverPinned
	})
	if c.h1Stream != nil {
		t.Errorf("recycled epollConn still points at pooled stream writer %p", c.h1Stream)
	}
}
