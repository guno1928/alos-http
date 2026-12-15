//go:build linux && amd64

package core

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

const (
	gcrG4b3Domain      = "slow.test"
	gcrG4b3BigBody     = 64 << 20
	gcrG4b3Chunk       = 64 << 10
	gcrG4b3Stalled     = 512 << 10
	gcrG4b3SmallBudget = 700 * time.Millisecond
)

func Test_GCR_g4b_3_SlowClientBlocksSharedUpstreamLoop(t *testing.T) {
	prev := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(prev)

	var sent atomic.Int64
	o := newInloopOrigin(t, func(req *http.Request, conn net.Conn, br *bufio.Reader) {
		if req.URL.Path == "/small" {
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", gcrG4b3BigBody)
		chunk := make([]byte, gcrG4b3Chunk)
		for written := 0; written < gcrG4b3BigBody; written += gcrG4b3Chunk {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
			sent.Add(gcrG4b3Chunk)
		}
	})
	ts := newTestServer(t, testServerOptions{
		Config: func(c *Config) { c.PlainHTTP = true; c.EnableCompress = true },
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{Domain: gcrG4b3Domain, Backends: []BackendConfig{{Addr: o.addr()}}})
		},
	})

	slow, err := net.Dial("tcp4", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	if _, err := slow.Write([]byte("GET /big HTTP/1.1\r\nHost: " + gcrG4b3Domain + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for sent.Load() < gcrG4b3Stalled && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if sent.Load() < gcrG4b3Stalled {
		buf := make([]byte, 512)
		_ = slow.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, _ := slow.Read(buf)
		t.Fatalf("setup: origin only streamed %d bytes; proxy answered %q", sent.Load(), buf[:n])
	}
	var last int64 = -1
	waitFor(t, 5*time.Second, func() bool {
		cur := sent.Load()
		stable := cur == last
		last = cur
		time.Sleep(60 * time.Millisecond)
		return stable
	})

	tr := &http.Transport{DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: gcrG4b3SmallBudget}
	req, err := http.NewRequest("GET", "http://"+ts.addr+"/small", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = gcrG4b3Domain
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("a small request through the same proxy origin stalled while another client was not reading a large response: %v (origin streamed %d bytes)", err, sent.Load())
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("small request: status %d body %q", resp.StatusCode, body)
	}
}
