//go:build linux && amd64

package core

import (
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

type staleWriterBox struct {
	mu sync.Mutex
	sw StreamWriter
}

func (b *staleWriterBox) set(sw StreamWriter) {
	b.mu.Lock()
	b.sw = sw
	b.mu.Unlock()
}

func (b *staleWriterBox) get() StreamWriter {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sw
}

func callRecovering(fn func() error) (panicked any, err error) {
	defer func() { panicked = recover() }()
	err = fn()
	return nil, err
}

func Test_GCR_a4_2_StaleStreamWriterCloseAfterHandlerReturnPanics(t *testing.T) {
	for _, tc := range []struct {
		name string
		tls  bool
		alpn string
	}{
		{"h1", false, ""},
		{"h2", true, "h2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var box staleWriterBox
			ts := newTestServer(t, testServerOptions{TLS: tc.tls, Routes: func(r *Router) {
				r.GET("/s", func(req *Request, resp *Response) {
					sw := resp.EnsureStreamWriter()
					if sw == nil {
						resp.Status(500).String("no stream writer")
						return
					}
					_ = sw.WriteHeader(200, [][2]string{{"content-length", "2"}}, "text/plain")
					_ = sw.WriteChunk([]byte("ok"))
					resp.SetStreamer(sw)
					box.set(sw)
				})
			}})
			var client *http.Client
			if tc.tls {
				client = ts.client(t, tc.alpn)
			} else {
				client = ts.client(t, "")
			}
			res, err := client.Get(ts.url("/s"))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if string(body) != "ok" {
				t.Fatalf("body %q", body)
			}
			time.Sleep(150 * time.Millisecond)
			stale := box.get()
			if stale == nil {
				t.Fatal("handler did not publish a stream writer")
			}
			for _, op := range []struct {
				name string
				fn   func() error
			}{{"Close", stale.Close}, {"Flush", stale.Flush}} {
				if p, _ := callRecovering(op.fn); p != nil {
					t.Errorf("%s: stale %s after the handler returned panicked: %v", tc.name, op.name, fmt.Sprint(p))
				}
			}
		})
	}
}
