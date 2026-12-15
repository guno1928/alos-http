//go:build linux && amd64

package core

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/guno1928/turbo"
)

type a3PanicOnRequestLog struct{ armed atomic.Bool }

func (h *a3PanicOnRequestLog) Enabled(context.Context, slog.Level) bool { return true }

func (h *a3PanicOnRequestLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "request" && h.armed.CompareAndSwap(true, false) {
		panic("injected panic inside the TLS HTTP/2 frame drain")
	}
	return nil
}

func (h *a3PanicOnRequestLog) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *a3PanicOnRequestLog) WithGroup(string) slog.Handler { return h }

func Test_GCR_a3_3_PanicInTLSH2DrainPoisonsRecycledSlot(t *testing.T) {
	hook := &a3PanicOnRequestLog{}
	ts := newTestServer(t, testServerOptions{
		TLS: true,
		Config: func(c *Config) {
			c.LogRequests = true
			c.Logger = slog.New(hook)
		},
		Routes: func(r *Router) {
			r.GET("/ping", func(req *Request, resp *Response) { resp.Status(200).String("pong") })
		},
	})
	hook.armed.Store(true)
	if resp, err := ts.client(t, "h2").Get(ts.url("/ping")); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	turbo.Sleep(100 * 1e6)
	stuck := a3OnWorkers(t, ts.srv, func(w *epollWorker) int {
		n := 0
		for _, slab := range w.pool.slabs {
			for i := range slab.conns {
				if c := &slab.conns[i]; c.fd < 0 && c.inTLSFrameDrain {
					n++
				}
			}
		}
		return n
	})
	resp, err := ts.client(t, "h2").Get(ts.url("/ping"))
	secondOK := false
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		secondOK = resp.StatusCode == 200 && string(body) == "pong"
	}
	if stuck != 0 || !secondOK {
		t.Fatalf("recycled epollConn slots with inTLSFrameDrain still set: %d; second HTTP/2 request healthy: %v (err=%v)", stuck, secondOK, err)
	}
}

func Test_GCR_a3_4_PanicInTLSH2DrainDoublePutsWriteBuffer(t *testing.T) {
	hook := &a3PanicOnRequestLog{}
	ts := newTestServer(t, testServerOptions{
		TLS: true,
		Config: func(c *Config) {
			c.LogRequests = true
			c.Logger = slog.New(hook)
		},
		Routes: func(r *Router) {
			r.GET("/ping", func(req *Request, resp *Response) { resp.Status(200).String("pong") })
		},
	})
	client := ts.client(t, "h2")
	for i := 0; i < 3; i++ {
		resp, err := client.Get(ts.url("/ping"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	hook.armed.Store(true)
	if resp, err := client.Get(ts.url("/ping")); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	turbo.Sleep(100 * 1e6)
	dup := a3OnWorkers(t, ts.srv, func(w *epollWorker) int {
		seen := map[*byte]bool{}
		for i := 0; i < 64; i++ {
			b := acquireIOBuf()
			p := &b[:1][0]
			if seen[p] {
				return 1
			}
			seen[p] = true
		}
		return 0
	})
	if dup != 0 {
		t.Fatalf("epollIOBufPool handed out the same backing array twice after a recovered panic in the TLS HTTP/2 drain")
	}
}
