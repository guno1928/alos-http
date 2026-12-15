//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/guno1928/turbo"
)

func Test_GCR_r1_8_UnstoppedHeartbeatInjectsIntoAnotherClientsStream(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	const heartbeatInterval = 150 * 1e6
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/sse", func(req *Request, resp *Response) {
			sse := resp.SSE()
			sse.StartHeartbeat(heartbeatInterval)
			_ = sse.Send("m", "x")
		})
		r.GET("/download", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, nil, "application/octet-stream")
			for i := 0; i < 12; i++ {
				_ = sw.WriteChunk([]byte("AAAA"))
				_ = sw.Flush()
				turbo.Sleep(20 * 1e6)
			}
			_ = sw.Close()
		})
	}})
	first := ts.dial(t)
	_, _ = io.WriteString(first, "GET /sse HTTP/1.1\r\nHost: h\r\n\r\n")
	if _, err := io.ReadAll(mustResponseBody(t, first)); err != nil {
		t.Fatalf("read sse: %v", err)
	}
	second := ts.dial(t)
	_, _ = io.WriteString(second, "GET /download HTTP/1.1\r\nHost: h\r\n\r\n")
	body, err := io.ReadAll(mustResponseBody(t, second))
	if err != nil {
		t.Fatalf("read download: %v", err)
	}
	if want := strings.Repeat("AAAA", 12); string(body) != want {
		t.Fatalf("download body corrupted by another request's SSE heartbeat goroutine: %q", body)
	}
}

func mustResponseBody(t *testing.T, c interface{ Read([]byte) (int, error) }) io.Reader {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.Body
}
