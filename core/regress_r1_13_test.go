//go:build linux && amd64

package core

import (
	"bufio"
	"bytes"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/guno1928/turbo"
)

func Test_GCR_r1_13_StaleWriterSendfilesVictimFileToUnrelatedClient(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	const fileName = "zz_gcr_r1_13.bin"
	if err := os.WriteFile(fileName, bytes.Repeat([]byte("PRIVATE-INVOICE-"), 24<<16), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(fileName) })
	var hijacked atomic.Bool
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/hj", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, nil, "text/plain")
			_ = sw.Flush()
			turbo.Sleep(50 * 1e6)
			if conn := req.HijackConn(); conn != nil {
				_ = conn.Close()
			}
			hijacked.Store(true)
		})
		r.GET("/invoice", func(req *Request, resp *Response) { _ = resp.SendFile(fileName) })
		r.GET("/ping", func(req *Request, resp *Response) { resp.String("pong") })
	}})

	attacker := ts.dial(t)
	if _, err := attacker.Write([]byte("GET /hj HTTP/1.1\r\nHost: h\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*harnessIOTimeout, hijacked.Load)
	turbo.Sleep(50 * 1e6)

	bystander := ts.dial(t)
	turbo.Sleep(50 * 1e6)

	victim := ts.dial(t)
	if _, err := victim.Write([]byte("GET /invoice HTTP/1.1\r\nHost: h\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		turbo.Sleep(150 * 1e6)
	}

	if _, err := bystander.Write([]byte("GET /ping HTTP/1.1\r\nHost: h\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(bystander)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("read bystander response: %v", err)
	}
	body := make([]byte, resp.ContentLength)
	if _, err := br.Read(body); err != nil {
		t.Fatalf("read bystander body: %v", err)
	}
	_ = bystander.SetReadDeadline(wallDeadline(150 * 1e6))
	extra := make([]byte, 4096)
	n, _ := br.Read(extra)
	if bytes.Contains(extra[:n], []byte("PRIVATE-INVOICE-")) {
		t.Fatalf("bystander on /ping received %d bytes of the victim's private file: %q", n, extra[:min(n, 32)])
	}
}
