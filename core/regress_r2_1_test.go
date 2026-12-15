//go:build linux && amd64

package core

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	r2TunnelDomain      = "ws.test"
	r2BackendResetDelay = 60 * time.Millisecond
	r2ClosedWait        = 600 * time.Millisecond
	r2IdleTimeout       = 300 * time.Millisecond
	r2TunnelMaxConns    = 4
)

type r2Backend struct {
	ln       net.Listener
	accepted atomic.Int64
}

func (b *r2Backend) addr() string { return b.ln.Addr().String() }

func r2UpgradeBackend(t testing.TB, afterUpgrade func(c net.Conn, br *bufio.Reader)) *r2Backend {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	b := &r2Backend{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			b.accepted.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				upgrade := false
				for {
					line, rerr := br.ReadString('\n')
					if rerr != nil {
						return
					}
					if strings.HasPrefix(strings.ToLower(line), "upgrade:") {
						upgrade = true
					}
					if line == "\r\n" {
						break
					}
				}
				if !upgrade {
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				afterUpgrade(c, br)
			}(c)
		}
	}()
	return b
}

func r2Echo(c net.Conn, br *bufio.Reader) { _, _ = io.Copy(c, br) }

func r2ResetAfterDelay(c net.Conn, _ *bufio.Reader) {
	turbo.Sleep(r2BackendResetDelay)
	_ = c.(*net.TCPConn).SetLinger(0)
}

func r2FinAfterDelay(_ net.Conn, _ *bufio.Reader) { turbo.Sleep(r2BackendResetDelay) }

func r2ClosedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(wallDeadline(d))
	var one [1]byte
	_, err := c.Read(one[:])
	if err == nil {
		return false
	}
	var ne net.Error
	return !(errors.As(err, &ne) && ne.Timeout())
}

func r2Proxy(t testing.TB, be *r2Backend, tweak func(*Config)) *testServer {
	t.Helper()
	return newTestServer(t, testServerOptions{
		Config: tweak,
		Routes: func(r *Router) {
			r.GET("/ping", func(req *Request, resp *Response) { resp.Status(200).String("pong") })
		},
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{
				Domain:   r2TunnelDomain,
				Backends: []BackendConfig{{Addr: be.addr()}},
			})
		},
	})
}

func r2GetServed(t testing.TB, addr string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, harnessIOTimeout)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(wallDeadline(r2ClosedWait))
	if _, err := io.WriteString(c, "GET /health HTTP/1.1\r\nHost: "+r2TunnelDomain+"\r\n\r\n"); err != nil {
		return false
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && strings.HasPrefix(line, "HTTP/1.1 200")
}

func Test_GCR_r2_1_TunnelBackendResetClosesClient(t *testing.T) {
	for _, mode := range []struct {
		name  string
		after func(net.Conn, *bufio.Reader)
	}{{"fin", r2FinAfterDelay}, {"rst", r2ResetAfterDelay}} {
		be := r2UpgradeBackend(t, mode.after)
		ts := r2Proxy(t, be, nil)
		conn := doUpgrade(t, ts.addr, r2TunnelDomain)
		defer conn.Close()
		closed := r2ClosedWithin(conn, r2ClosedWait)
		t.Logf("backend %s after 101: client side closed by proxy within %v = %v", mode.name, r2ClosedWait, closed)
		if !closed {
			t.Errorf("backend %s: client tunnel half is still open %v after the backend connection is gone", mode.name, r2ClosedWait)
		}
	}
}

func Test_GCR_r2_1_TunnelEscapesIdleTimeout(t *testing.T) {
	be := r2UpgradeBackend(t, r2Echo)
	ts := r2Proxy(t, be, func(c *Config) { r2ShortTimeouts(c) })

	tunnel := doUpgrade(t, ts.addr, r2TunnelDomain)
	defer tunnel.Close()

	control := ts.dial(t)
	if _, err := io.WriteString(control, "GET /ping HTTP/1.1\r\nHost: "+harnessDomain+"\r\n\r\n"); err != nil {
		t.Fatalf("control write: %v", err)
	}
	cbr := bufio.NewReader(control)
	resp, _ := readH1Response(t, cbr, "GET")
	if resp.StatusCode != 200 {
		t.Fatalf("control status %d", resp.StatusCode)
	}

	controlClosed := false
	deadline := turbo.Deadline(4 * time.Second)
	for turbo.Until(deadline) > 0 {
		if r2ClosedWithin(control, 100*time.Millisecond) {
			controlClosed = true
			break
		}
	}
	if !controlClosed {
		t.Fatalf("inconclusive: the plain idle keep-alive connection was not reaped within 4s at IdleTimeout=%v", r2IdleTimeout)
	}
	t.Logf("plain idle connection reaped; tunnel idle for the same period")

	_ = tunnel.SetDeadline(wallDeadline(r2ClosedWait))
	if _, err := io.WriteString(tunnel, "still-here"); err != nil {
		return
	}
	got := make([]byte, len("still-here"))
	if _, err := io.ReadFull(tunnel, got); err != nil {
		return
	}
	t.Errorf("idle tunnel survived IdleTimeout=%v (echoed %q) while a plain idle connection was closed", r2IdleTimeout, got)
}

func Test_GCR_r2_1_DeadTunnelsHoldMaxConns(t *testing.T) {
	for _, mode := range []struct {
		name  string
		after func(net.Conn, *bufio.Reader)
	}{{"idle", r2Echo}, {"backend-rst", r2ResetAfterDelay}} {
		be := r2UpgradeBackend(t, mode.after)
		ts := r2Proxy(t, be, func(c *Config) {
			c.MaxConns = r2TunnelMaxConns
			r2ShortTimeouts(c)
		})
		if !r2GetServed(t, ts.addr) {
			t.Fatalf("%s: baseline GET not served", mode.name)
		}
		var held []net.Conn
		for i := 0; i < r2TunnelMaxConns; i++ {
			held = append(held, doUpgrade(t, ts.addr, r2TunnelDomain))
		}
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		turbo.Sleep(4 * r2IdleTimeout)
		recovered := false
		deadline := turbo.Deadline(2 * time.Second)
		for turbo.Until(deadline) > 0 {
			if r2GetServed(t, ts.addr) {
				recovered = true
				break
			}
			turbo.Sleep(harnessPollInterval)
		}
		t.Logf("%s: %d tunnels held by attacker, MaxConns=%d, backend accepted=%d, service recovered=%v",
			mode.name, len(held), r2TunnelMaxConns, be.accepted.Load(), recovered)
		if !recovered {
			t.Errorf("%s: %d silent tunnels hold every MaxConns slot for more than 2s (IdleTimeout=%v); new clients are refused", mode.name, len(held), r2IdleTimeout)
		}
	}
}

func r2ShortTimeouts(c *Config) {
	c.IdleTimeout = r2IdleTimeout
	c.ReadTimeout = r2IdleTimeout
	c.ReadHeaderTimeout = r2IdleTimeout
}

func r2KeepAliveRequest(t *testing.T, ts *testServer, host, path string) net.Conn {
	t.Helper()
	c := ts.dial(t)
	if _, err := io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("%s%s: status line %q err=%v", host, path, line, err)
	}
	return c
}

func Test_GCR_r2_1_ProxiedKeepAliveConnectionIsNeverReaped(t *testing.T) {
	be := r2UpgradeBackend(t, r2Echo)
	ts := r2Proxy(t, be, r2ShortTimeouts)

	plain := r2KeepAliveRequest(t, ts, harnessDomain, "/ping")
	proxied := r2KeepAliveRequest(t, ts, r2TunnelDomain, "/health")

	plainClosed := false
	deadline := turbo.Deadline(4 * time.Second)
	for turbo.Until(deadline) > 0 {
		if r2ClosedWithin(plain, 100*time.Millisecond) {
			plainClosed = true
			break
		}
	}
	if !plainClosed {
		t.Fatalf("inconclusive: the keep-alive connection that served a router handler was not reaped within 4s at IdleTimeout=ReadTimeout=ReadHeaderTimeout=%v", r2IdleTimeout)
	}
	t.Logf("router-handler keep-alive connection reaped; waiting for the connection that served a proxied request")
	proxiedClosed := r2ClosedWithin(proxied, 2*time.Second)
	t.Logf("proxied keep-alive connection closed within a further 2s = %v", proxiedClosed)
	if !proxiedClosed {
		t.Errorf("a keep-alive connection that has served a proxied request is never closed by the idle/read-header timeout (%v)", r2IdleTimeout)
	}
}

func Test_GCR_r2_1_IdleProxiedKeepAlivesHoldMaxConns(t *testing.T) {
	be := r2UpgradeBackend(t, r2Echo)
	ts := r2Proxy(t, be, func(c *Config) {
		r2ShortTimeouts(c)
		c.MaxConns = r2TunnelMaxConns
	})
	var held []net.Conn
	for i := 0; i < r2TunnelMaxConns; i++ {
		held = append(held, r2KeepAliveRequest(t, ts, r2TunnelDomain, "/health"))
	}
	turbo.Sleep(4 * r2IdleTimeout)
	recovered := false
	deadline := turbo.Deadline(2 * time.Second)
	for turbo.Until(deadline) > 0 {
		if r2GetServed(t, ts.addr) {
			recovered = true
			break
		}
		turbo.Sleep(harnessPollInterval)
	}
	t.Logf("%d idle keep-alive connections that each made one proxied request, MaxConns=%d, service recovered=%v", len(held), r2TunnelMaxConns, recovered)
	if !recovered {
		t.Errorf("%d idle connections, each after a single proxied request, hold every MaxConns slot for more than 2s with all timeouts at %v", len(held), r2IdleTimeout)
	}
}
