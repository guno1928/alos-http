//go:build linux && amd64

package core

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"

	"github.com/guno1928/turbo"
)

func a3OnWorkers(t *testing.T, s *Server, fn func(*epollWorker) int) int {
	t.Helper()
	s.wakersMu.Lock()
	var workers []*epollWorker
	for k := range s.wakers {
		if w, ok := k.(*epollWorker); ok {
			workers = append(workers, w)
		}
	}
	s.wakersMu.Unlock()
	total := 0
	for _, w := range workers {
		res := make(chan int, 1)
		w.postTask(func(w *epollWorker) { res <- fn(w) })
		deadline := turbo.Deadline(2 * harnessIOTimeout)
		got := false
		for !got && turbo.Until(deadline) > 0 {
			select {
			case v := <-res:
				total += v
				got = true
			default:
				turbo.Sleep(5 * 1e6)
			}
		}
		if !got {
			t.Fatalf("worker did not run the probe task")
		}
	}
	return total
}

func Test_GCR_a3_1_HijackAfterStreamLeavesStaleH1Stream(t *testing.T) {
	var handlerDone atomic.Bool
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/hj", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.WriteHeader(200, nil, "text/plain")
			_ = sw.Flush()
			turbo.Sleep(50 * 1e6)
			if conn := req.HijackConn(); conn != nil {
				_ = conn.Close()
			}
			handlerDone.Store(true)
		})
	}})
	c := ts.dial(t)
	if _, err := c.Write([]byte("GET /hj HTTP/1.1\r\nHost: " + ts.domain + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*harnessIOTimeout, handlerDone.Load)
	turbo.Sleep(50 * 1e6)
	stale := 0
	waitFor(t, 2*harnessIOTimeout, func() bool {
		stale = a3OnWorkers(t, ts.srv, func(w *epollWorker) int {
			n := 0
			for _, slab := range w.pool.slabs {
				for i := range slab.conns {
					c := &slab.conns[i]
					if c.fd < 0 && c.h1Stream != nil {
						n++
					}
				}
			}
			return n
		})
		return true
	})
	if stale != 0 {
		t.Fatalf("recycled/taken-over epollConn slots still point at a pooled H1 stream writer: %d", stale)
	}
}

func a3H2cConn(t *testing.T, ts *testServer, path string) net.Conn {
	t.Helper()
	c := ts.dial(t)
	frame := func(typ, flags byte, stream uint32, payload []byte) []byte {
		h := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), typ, flags, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(h[5:], stream)
		return append(h, payload...)
	}
	block := []byte{0x82, 0x86, 0x44, byte(len(path))}
	block = append(block, path...)
	block = append(block, 0x41, byte(len(ts.domain)))
	block = append(block, ts.domain...)
	out := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	out = append(out, frame(4, 0, 0, nil)...)
	out = append(out, frame(1, 0x4|0x1, 1, block)...)
	if _, err := c.Write(out); err != nil {
		t.Fatal(err)
	}
	return c
}

func Test_GCR_a3_2_H2EndedInFlightLeaksWhenWriterNeverWroteHeader(t *testing.T) {
	var started, finished atomic.Bool
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/h2s", func(req *Request, resp *Response) {
			sw := resp.EnsureStreamWriter()
			_ = sw.Flush()
			started.Store(true)
			done := req.Context().Done()
			deadline := turbo.Deadline(2 * harnessIOTimeout)
			for turbo.Until(deadline) > 0 {
				select {
				case <-done:
					turbo.Sleep(30 * 1e6)
					finished.Store(true)
					return
				default:
					turbo.Sleep(5 * 1e6)
				}
			}
			finished.Store(true)
		})
	}})
	c := a3H2cConn(t, ts, "/h2s")
	waitFor(t, 2*harnessIOTimeout, started.Load)
	turbo.Sleep(50 * 1e6)
	rst := []byte{0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8}
	if _, err := c.Write(rst); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*harnessIOTimeout, finished.Load)
	turbo.Sleep(100 * 1e6)
	leaked := a3OnWorkers(t, ts.srv, func(w *epollWorker) int {
		n := 0
		for _, cc := range w.conns {
			if cc != nil && cc.fd >= 0 && cc.inFlight == 0 && len(cc.h2Streaming) == 0 {
				n += cc.h2EndedInFlight
			}
		}
		return n
	})
	if leaked != 0 {
		t.Fatalf("h2EndedInFlight stayed at %d after the stream finished with no response header", leaked)
	}
}
