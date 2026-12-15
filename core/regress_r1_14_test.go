//go:build linux && amd64

package core

import (
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/guno1928/turbo"
)

func Test_GCR_r1_14_PooledWriterIsFailedAfterAttackerClosesConnection(t *testing.T) {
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
	}})
	attacker := ts.dial(t)
	if _, err := attacker.Write([]byte("GET /bug HTTP/1.1\r\nHost: h\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*harnessIOTimeout, bugDone.Load)
	turbo.Sleep(50 * 1e6)
	_ = attacker.Close()
	turbo.Sleep(100 * 1e6)

	sw := epollH1StreamWriterPool.Get().(*epollH1StreamWriter)
	sw.mu.Lock()
	finished, err := sw.finished, sw.err
	sw.mu.Unlock()
	if finished || err != nil {
		t.Fatalf("writer taken from the pool is already failed: finished=%v err=%v", finished, err)
	}
}
