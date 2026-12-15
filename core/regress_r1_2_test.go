//go:build linux && amd64

package core

import (
	"bufio"
	"net/http"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/guno1928/turbo"
)

func Test_GCR_r1_2_AttackerPoisonsPooledWriterVictimStreamHangs(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	var bugDone atomic.Bool
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/bug", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.Flush()
			turbo.Sleep(50 * 1e6)
			bugDone.Store(true)
		})
		r.GET("/victim", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, [][2]string{{"Content-Length", "5"}}, "text/plain")
			_ = sw.WriteChunk([]byte("hello"))
			_ = sw.Close()
		})
	}})

	before, _ := ts.rawH1(t, "GET /victim HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	if before.StatusCode != 200 {
		t.Fatalf("baseline victim status %d", before.StatusCode)
	}

	attacker := ts.dial(t)
	if _, err := attacker.Write([]byte("GET /bug HTTP/1.1\r\nHost: h\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*harnessIOTimeout, bugDone.Load)
	turbo.Sleep(50 * 1e6)
	_ = attacker.Close()
	turbo.Sleep(100 * 1e6)

	victim := ts.dial(t)
	if _, err := victim.Write([]byte("GET /victim HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = victim.SetReadDeadline(wallDeadline(150 * 1e6 * 4))
	resp, err := http.ReadResponse(bufio.NewReader(victim), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("victim never got a response after the attacker closed its connection: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("victim status %d", resp.StatusCode)
	}
}
