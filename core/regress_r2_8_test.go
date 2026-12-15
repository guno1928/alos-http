//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

func Test_GCR_r2_8_ProxiedKeepAliveConnectionIsNeverReapedOverTLS(t *testing.T) {
	be := r2UpgradeBackend(t, r2Echo)
	ts := newTestServer(t, testServerOptions{
		TLS:    true,
		Config: r2ShortTimeouts,
		Routes: func(r *Router) {
			r.GET("/ping", func(req *Request, resp *Response) { resp.Status(200).String("pong") })
		},
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{Domain: r2TunnelDomain, Backends: []BackendConfig{{Addr: be.addr()}}})
		},
	})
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
		t.Fatalf("inconclusive: the TLS keep-alive connection that served a router handler was not reaped within 4s")
	}
	proxiedClosed := r2ClosedWithin(proxied, 2*time.Second)
	t.Logf("TLS: router-handler connection reaped; proxied keep-alive connection closed within a further 2s = %v", proxiedClosed)
	if !proxiedClosed {
		t.Errorf("TLS: a keep-alive connection that has served a proxied request is never closed by the idle/read-header timeout (%v)", r2IdleTimeout)
	}
}

func Test_GCR_r2_8_HostPortPoisonsCacheOverH2(t *testing.T) {
	var hits atomic.Int64
	be := newInloopOrigin(t, func(req *http.Request, conn net.Conn, _ *bufio.Reader) {
		hits.Add(1)
		r2Reply(conn, "text/html", "<script>var base='"+req.Header.Get("X-Forwarded-Host")+"';</script>")
	})
	ts := newTestServer(t, testServerOptions{
		TLS: true,
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{Domain: harnessDomain, Backends: []BackendConfig{{Addr: be.addr()}}})
			s.SetProxyCache(ProxyCacheConfig{
				Rules:         []CacheRule{{PathPrefix: "/", MaxAge: r2CacheTTL}},
				MaxEntrySize:  r2CacheMaxEntrySize,
				DefaultMaxAge: r2CacheTTL,
			})
		},
	})
	client := ts.client(t, "h2")
	fetch := func(host string) (string, string) {
		req, err := http.NewRequest("GET", ts.url("/home"), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("host %q: %v", host, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.Proto, string(body)
	}
	proto, attacker := fetch(harnessDomain + r2XSSHostSuffix)
	t.Logf("attacker over %s: %q", proto, attacker)
	if !strings.Contains(attacker, "alert(document.domain)") {
		t.Fatalf("precondition: origin did not reflect the authority: %q", attacker)
	}
	_, victim := fetch(harnessDomain)
	t.Logf("clean client body: %q (backend hits=%d)", victim, hits.Load())
	if strings.Contains(victim, "alert(document.domain)") {
		t.Errorf("clean H2 request for %q was served the entry poisoned through :authority %q", harnessDomain, harnessDomain+r2XSSHostSuffix)
	}
}
