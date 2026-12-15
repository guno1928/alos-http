//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

func Test_GCR_a4_3_StaleStreamWriterInjectsIntoAnotherConnection(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	var box staleWriterBox
	reused := make(chan bool, 1)
	proceed := make(chan struct{})
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/first", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, [][2]string{{"content-length", "2"}}, "text/plain")
			_ = sw.WriteChunk([]byte("ok"))
			resp.SetStreamer(sw)
			box.set(sw)
		})
		r.GET("/second", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, nil, "text/plain")
			resp.SetStreamer(sw)
			_ = sw.WriteChunk([]byte("B1;"))
			reused <- sw == box.get()
			<-proceed
			_ = sw.WriteChunk([]byte("B-END"))
			_ = sw.Close()
		})
	}})
	client := ts.client(t, "")
	hit := false
	for attempt := 0; attempt < 40 && !hit; attempt++ {
		res, err := client.Get(ts.url("/first"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		time.Sleep(20 * time.Millisecond)

		c := ts.dial(t)
		if _, err := io.WriteString(c, "GET /second HTTP/1.1\r\nHost: "+ts.domain+"\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		same := <-reused
		if same {
			_ = box.get().WriteChunk([]byte("LEAKED-FROM-STALE-HANDLE;"))
			hit = true
		}
		proceed <- struct{}{}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = c.Close()
		if same && strings.Contains(string(body), "LEAKED-FROM-STALE-HANDLE") {
			t.Fatalf("attempt %d: connection B (a different client, never touched by the stale handle owner) received bytes written through a handle retained from connection A: %q", attempt, body)
		}
	}
	if !hit {
		t.Skip("pooled writer was never handed out twice in 40 attempts")
	}
}
