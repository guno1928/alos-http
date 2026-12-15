//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

func Test_GCR_r1_4_PathVariantsBypassLoginRateLimitOnProxiedOrigin(t *testing.T) {
	var loginHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := url.PathUnescape(strings.SplitN(r.RequestURI, ";", 2)[0])
		if path.Clean(raw) == "/login" {
			loginHits.Add(1)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(origin.Close)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	srv := New(Config{Addr: addr, PlainHTTP: true, HTTPAddr: "-", Listeners: 1, MaxConnsPerIP: -1})
	srv.AddProxyDomain(DomainConfig{Domain: "origin.test", Backends: []BackendConfig{{Addr: strings.TrimPrefix(origin.URL, "http://")}}})
	srv.AddRateLimitRule(RateLimitRule{Path: "/login", MaxReqs: 2, Window: time.Minute, BlockFor: time.Minute})
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() { stopServer(srv) })
	waitForProxy(t, addr)

	statusOf := func(target string) string {
		c, err := net.DialTimeout("tcp4", addr, harnessIOTimeout)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(wallDeadline(harnessIOTimeout))
		_, _ = io.WriteString(c, "GET "+target+" HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line)
	}
	for i := 0; i < 5; i++ {
		statusOf("/login")
	}
	if got := statusOf("/login"); !strings.Contains(got, "429") {
		t.Fatalf("exact /login was not rate limited after 6 requests: %q", got)
	}
	before := loginHits.Load()
	variants := []string{"//login", "/./login", "/login/", "/%6cogin", "/x/../login", "/login;a=1"}
	for round := 0; round < 3; round++ {
		for _, v := range variants {
			statusOf(v)
		}
	}
	turbo.Sleep(50 * 1e6)
	extra := loginHits.Load() - before
	if extra > 0 {
		t.Fatalf("rule /login MaxReqs=2 is exhausted, yet %d of %d variant requests still reached the origin's login handler", extra, 3*len(variants))
	}
}
