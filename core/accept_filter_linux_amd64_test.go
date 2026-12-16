//go:build linux && amd64

package core

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

type countingConn struct {
	net.Conn
	received atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Add(int64(n))
	return n, err
}

func startFilteredTLSServer(t *testing.T, refuse *atomic.Bool, seen *atomic.Pointer[netip.Addr]) string {
	t.Helper()
	addr := reserveLocalAddr(t)
	srv := New(Config{
		Addr:          addr,
		HTTPAddr:      "-",
		LogRequests:   false,
		MaxConnsPerIP: -1,
		Certs:         []CertConfig{{Domain: "filter.test", Source: CertSelfSigned}},
		AcceptFilter: func(ip netip.Addr) bool {
			seen.Store(&ip)
			return !refuse.Load()
		},
	})
	srv.Router.GET("/ok", func(_ *Request, resp *Response) { resp.String("ok") })
	go func() { _ = srv.ListenAndServeTLS() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := dialFilterTLS(addr); err == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("TLS server never came up")
	return ""
}

func dialFilterTLS(addr string) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: 500 * time.Millisecond}, "tcp", addr,
		&tls.Config{InsecureSkipVerify: true, ServerName: "filter.test"})
}

func TestAcceptFilterRefusesBeforeTLS(t *testing.T) {
	var refuse atomic.Bool
	var seen atomic.Pointer[netip.Addr]
	addr := startFilteredTLSServer(t, &refuse, &seen)
	if got := seen.Load(); got == nil || *got != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("filter saw %v, want the client address 127.0.0.1", got)
	}

	refuse.Store(true)
	raw, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	counted := &countingConn{Conn: raw}
	defer counted.Close()
	_ = counted.SetDeadline(time.Now().Add(2 * time.Second))
	client := tls.Client(counted, &tls.Config{InsecureSkipVerify: true, ServerName: "filter.test"})
	err = client.Handshake()
	if err == nil {
		t.Fatal("a refused connection completed the TLS handshake")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("a refused connection was left open instead of closed")
	}
	if n := counted.received.Load(); n != 0 {
		t.Fatalf("a refused connection received %d bytes, want none", n)
	}

	refuse.Store(false)
	c, err := dialFilterTLS(addr)
	if err != nil {
		t.Fatalf("an allowed connection failed after refusals: %v", err)
	}
	_ = c.Close()
}
