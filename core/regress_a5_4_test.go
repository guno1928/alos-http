//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func Test_GCR_a5_4_StaleSSEHeartbeatWritesIntoNextConnection(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/a", func(req *Request, resp *Response) {
			sse := resp.SSE()
			if sse == nil {
				return
			}
			_ = sse.SendData("hello")
			sse.StartHeartbeat(20 * time.Millisecond)
		})
		r.GET("/b", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, nil, "text/plain")
			resp.SetStreamer(sw)
			_ = sw.WriteChunk([]byte("B1"))
			_ = sw.Flush()
			time.Sleep(150 * time.Millisecond)
			_ = sw.WriteChunk([]byte("B2"))
			_ = sw.Close()
		})
	}})
	ca, err := net.Dial("tcp4", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	_, _ = io.WriteString(ca, "GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	_ = ca.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadAll(ca)

	cb, err := net.Dial("tcp4", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	_, _ = io.WriteString(cb, "GET /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	_ = cb.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(cb), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	t.Logf("B received body %q", string(body))
	if string(body) != "B1B2" || strings.Contains(string(body), "ping") {
		t.Errorf("connection B received %q, want exactly B1B2: a heartbeat goroutine of finished connection A wrote into B through the recycled stream writer", string(body))
	}
}
