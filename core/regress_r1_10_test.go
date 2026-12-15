//go:build linux && amd64

package core

import (
	"bytes"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

func settledHeapBytes() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func Test_GCR_r1_10_TimeoutMiddlewareBuffersWholeFilePerRequest(t *testing.T) {
	const fileName = "zz_gcr_r1_10.bin"
	const fileSize = 24 << 20
	const clients = 6
	if err := os.WriteFile(fileName, bytes.Repeat([]byte("F"), fileSize), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(fileName) })
	serve := func(req *Request, resp *Response) { _ = resp.SendFile(fileName) }
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/plain", serve)
		r.GET("/timed", Timeout(10*time.Second)(serve))
	}})
	growthFor := func(path string) int64 {
		before := settledHeapBytes()
		for i := 0; i < clients; i++ {
			c := ts.dial(t)
			_, _ = c.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: h\r\n\r\n"))
		}
		for i := 0; i < 3; i++ {
			turbo.Sleep(150 * 1e6)
		}
		return settledHeapBytes() - before
	}
	plain := growthFor("/plain")
	timed := growthFor("/timed")
	t.Logf("%d non-reading clients x %d MiB file: heap growth via streaming route %d MiB, via Timeout-wrapped route %d MiB", clients, fileSize>>20, plain>>20, timed>>20)
	if timed > 2*fileSize {
		t.Fatalf("Timeout-wrapped SendFile retained %d MiB for %d clients (file is %d MiB); streaming route retained %d MiB", timed>>20, clients, fileSize>>20, plain>>20)
	}
}
