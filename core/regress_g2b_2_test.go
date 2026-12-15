//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"os"
	"strings"
	"testing"
)

func Test_GCR_g2b_2_SendFileDropsHandlerHeaders(t *testing.T) {
	name := "zz_gcr_g2b_2.txt"
	if err := os.WriteFile(name, []byte("hello file body"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(name) })
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/f", func(req *Request, resp *Response) {
			resp.SetHeader("X-Frame-Options", "DENY")
			resp.SetHeader("Set-Cookie", "sid=abc; HttpOnly")
			_ = resp.SendFile(name)
		})
	}})
	resp, body := ts.rawH1(t, "GET /f HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if string(body) != "hello file body" {
		t.Fatalf("body %q", body)
	}
	if resp.Header.Get("X-Frame-Options") == "" || resp.Header.Get("Set-Cookie") == "" {
		t.Fatalf("handler/middleware headers dropped on SendFile response: %v", resp.Header)
	}
}

func Test_GCR_g2b_2_EmptyWriteChunkEndsChunkedResponse(t *testing.T) {
	srv := New(Config{Addr: freeLoopbackAddr(t), HTTPAddr: "-"})
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	w := srv.NewPlainH1StreamWriter(a)
	go func() {
		_ = w.WriteHeader(200, nil, "text/plain")
		_ = w.WriteChunk(nil)
		_ = w.WriteChunk([]byte("after"))
		_ = w.Close()
		_ = a.Close()
	}()
	raw, _ := io.ReadAll(bufio.NewReader(b))
	s := string(raw)
	first := strings.Index(s, "0\r\n\r\n")
	if first >= 0 && strings.Contains(s[first+5:], "after") {
		t.Fatalf("empty WriteChunk emitted the terminating chunk; later data follows it: %q", s)
	}
}
