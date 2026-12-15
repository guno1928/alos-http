//go:build linux && amd64

package core

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

const (
	r2SlowDomain    = "slow.test"
	r2FastDomain    = "fast.test"
	r2HeldBodyBytes = 64 << 20
	r2HeldH2Conns   = 8
	r2ACMEDomain    = "acme.test"
	r2ACMEToken     = "tok1"
	r2ACMEKeyAuth   = "tok1.LOCALKEYAUTH"
)

func Test_GCR_r2_7_SlowOriginExhaustsServerWideH2ProxyBudgetForEveryDomain(t *testing.T) {
	release := make(chan struct{})
	slow := proxyFixShapedOrigin(t, release)
	t.Cleanup(func() { close(release) })
	fast := newInloopOrigin(t, func(req *http.Request, conn net.Conn, _ *bufio.Reader) {
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
	srv, addr := proxyFixStart(t, Config{}, []DomainConfig{
		{Domain: r2SlowDomain, Backends: []BackendConfig{{Addr: slow.addr()}}},
		{Domain: r2FastDomain, Backends: []BackendConfig{{Addr: fast.addr()}}},
	}, nil)

	for i := 0; i < r2HeldH2Conns; i++ {
		c := proxyFixH2cDial(t, addr)
		t.Cleanup(func() { _ = c.Close() })
		if _, err := c.Write(proxyFixH2Request(1, "GET", r2SlowDomain, fmt.Sprintf("/hold/%d", r2HeldBodyBytes))); err != nil {
			t.Fatalf("write held request: %v", err)
		}
	}
	slowOriginShare := proxyH2ServerBufferBudget / proxyH2BackendBudgetShare
	proxyFixEventually(t, "slow origin holds its whole share of the H2 proxy buffer budget", func() bool {
		return proxyFixH2Buffered(srv) >= slowOriginShare
	})
	if held := proxyFixH2Buffered(srv); held > slowOriginShare {
		t.Fatalf("one origin reserved %d bytes, above its share %d", held, slowOriginShare)
	}
	t.Logf("reserved %d bytes of the server-wide budget %d with %d H2 connections to one slow origin", proxyFixH2Buffered(srv), proxyH2ServerBufferBudget, r2HeldH2Conns)

	victim := proxyFixH2cDial(t, addr)
	defer victim.Close()
	if _, err := victim.Write(proxyFixH2Request(1, "GET", r2FastDomain, "/")); err != nil {
		t.Fatalf("write victim request: %v", err)
	}
	got := victim.collect(t, 1)[1]
	t.Logf("victim request for a 2-byte response from a different, healthy domain: status=%s body=%q", got.status, got.body)
	if got.status != "200" {
		t.Errorf("a healthy domain was refused with status %s (%q) because a different domain's slow origin holds the shared H2 buffer budget", got.status, got.body)
	}
}

func Test_GCR_r2_7_ACMENodeProxiesChallengeInsteadOfServingLocalToken(t *testing.T) {
	node := r2NewCaptureOrigin(t)
	cfg := Config{MaxConnsPerIP: -1, ACME: &ACMEConfig{
		Email:    "ops@" + r2ACMEDomain,
		CacheDir: t.TempDir(),
		Domains:  []string{r2ACMEDomain},
		ACMENode: "http://" + node.addr() + "/directory",
	}}
	srv, _, httpAddr := proxyFixStartTLS(t, cfg, nil)
	ai := srv.acme.Load()
	if ai == nil {
		t.Fatalf("ACME integration not active")
	}
	ai.challenges.Store(r2ACMEDomain, &acmeChallenge{token: r2ACMEToken, auth: r2ACMEKeyAuth})

	c, err := net.DialTimeout("tcp4", httpAddr, harnessIOTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(wallDeadline(harnessIOTimeout))
	_, _ = io.WriteString(c, "GET /.well-known/acme-challenge/"+r2ACMEToken+" HTTP/1.1\r\nHost: "+r2ACMEDomain+"\r\nX-Probe: attacker-header\r\nConnection: close\r\n\r\n")
	wire, _ := io.ReadAll(c)
	seen := node.captured()
	t.Logf("wire=%q\nACME node saw %q", string(wire), seen)
	if !strings.Contains(string(wire), r2ACMEKeyAuth) {
		t.Errorf("a challenge token held locally was not served locally; the request was proxied to the ACME directory host instead (node saw challenge request: %v, X-Probe forwarded: %v)",
			strings.Contains(seen, "acme-challenge/"+r2ACMEToken), strings.Contains(seen, "X-Probe: attacker-header"))
	}
}
