//go:build linux && amd64

package core

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	r2LargeBodySize   = 8 << 20
	r2AbortChunk      = 64 << 10
	r2AbortReadBytes  = 512
	r2MaxAborts       = 40
	r2AbortSpacing    = 20 * time.Millisecond
	r2EjectionSettle  = 150 * time.Millisecond
	r2AbortBackendMax = 2
)

func r2LargeBodyBackend(t *testing.T, served *atomic.Int64) *inloopOrigin {
	t.Helper()
	chunk := make([]byte, r2AbortChunk)
	return newInloopOrigin(t, func(req *http.Request, conn net.Conn, _ *bufio.Reader) {
		served.Add(1)
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", r2LargeBodySize)
		for sent := 0; sent < r2LargeBodySize; sent += len(chunk) {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	})
}

func r2AbortDownload(t testing.TB, addr string) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, harnessIOTimeout)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.SetDeadline(wallDeadline(harnessIOTimeout))
	if _, err := io.WriteString(c, "GET /download HTTP/1.1\r\nHost: "+r2CacheDomain+"\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, _ = io.ReadFull(c, make([]byte, r2AbortReadBytes))
	_ = c.(*net.TCPConn).SetLinger(0)
	_ = c.Close()
}

func Test_GCR_r2_6_ClientAbortsEjectHealthyBackends(t *testing.T) {
	for _, mode := range []struct {
		name     string
		compress bool
	}{{"in-loop", false}, {"legacy-dispatch", true}} {
		var servedA, servedB atomic.Int64
		a := r2LargeBodyBackend(t, &servedA)
		b := r2LargeBodyBackend(t, &servedB)
		ts := newTestServer(t, testServerOptions{
			Config: func(c *Config) { c.EnableCompress = mode.compress },
			Setup: func(s *Server) {
				s.AddProxyDomain(DomainConfig{
					Domain:   r2CacheDomain,
					Backends: []BackendConfig{{Addr: a.addr()}, {Addr: b.addr()}},
				})
			},
		})
		ds := ts.srv.proxy.Load().Lookup(r2CacheDomain)
		if ds == nil || len(ds.backends) != r2AbortBackendMax {
			t.Fatalf("%s: domain state missing", mode.name)
		}
		ejectedCount := func() int {
			now := turbo.UnixNano()
			n := 0
			for _, be := range ds.backends {
				if be.ejected(now) {
					n++
				}
			}
			return n
		}
		aborts := 0
		for aborts < r2MaxAborts && ejectedCount() == 0 {
			r2AbortDownload(t, ts.addr)
			aborts++
			turbo.Sleep(r2AbortSpacing)
		}
		turbo.Sleep(r2EjectionSettle)
		t.Logf("%s: client aborts=%d ejected backends=%d (A served %d, B served %d)", mode.name, aborts, ejectedCount(), servedA.Load(), servedB.Load())
		if ejectedCount() > 0 {
			t.Errorf("%s: %d client-side aborts of healthy downloads got a healthy backend ejected from rotation", mode.name, aborts)
		}
	}
}
