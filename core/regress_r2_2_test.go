//go:build linux && amd64

package core

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	r2CacheDomain       = "origin.test"
	r2CacheTTL          = 30 * time.Second
	r2CacheMaxEntrySize = 1 << 20
	r2XSSHostSuffix     = ":'-alert(document.domain)-'"
	r2AttackerIdentity  = "tok-attacker"
	r2AttackerName      = "<img src=x onerror=alert(1)>"
	r2AnonymousName     = "anonymous"
)

func r2CachingProxy(t testing.TB, be *inloopOrigin) *testServer {
	t.Helper()
	return newTestServer(t, testServerOptions{
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{
				Domain:   r2CacheDomain,
				Backends: []BackendConfig{{Addr: be.addr()}},
			})
			s.SetProxyCache(ProxyCacheConfig{
				Rules:         []CacheRule{{PathPrefix: "/", MaxAge: r2CacheTTL}},
				MaxEntrySize:  r2CacheMaxEntrySize,
				DefaultMaxAge: r2CacheTTL,
			})
		},
	})
}

func r2Reply(conn net.Conn, contentType, body string) {
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", contentType, len(body), body)
}

func r2Get(t *testing.T, ts *testServer, target string, extraHeaders ...string) string {
	t.Helper()
	raw := "GET " + target + " HTTP/1.1\r\n" + strings.Join(extraHeaders, "")
	_, body := ts.rawH1(t, raw+"\r\n")
	return string(body)
}

func Test_GCR_r2_2_HostPortPoisonsCacheForCleanClients(t *testing.T) {
	var hits atomic.Int64
	be := newInloopOrigin(t, func(req *http.Request, conn net.Conn, _ *bufio.Reader) {
		hits.Add(1)
		r2Reply(conn, "text/html", "<script>var base='"+req.Header.Get("X-Forwarded-Host")+"';</script>")
	})
	ts := r2CachingProxy(t, be)

	attacker := r2Get(t, ts, "/home", "Host: "+r2CacheDomain+r2XSSHostSuffix+"\r\n")
	t.Logf("attacker response : %q", attacker)
	if !strings.Contains(attacker, "alert(document.domain)") {
		t.Fatalf("precondition: backend did not reflect the forwarded host: %q", attacker)
	}

	victim := r2Get(t, ts, "/home", "Host: "+r2CacheDomain+"\r\n")
	t.Logf("clean client body : %q (backend hits=%d)", victim, hits.Load())
	if strings.Contains(victim, "alert(document.domain)") {
		t.Errorf("clean request for Host %q was served the entry poisoned through Host %q", r2CacheDomain, r2CacheDomain+r2XSSHostSuffix)
	}
}

func Test_GCR_r2_2_UnkeyedForwardedHeadersPoisonCache(t *testing.T) {
	var hits atomic.Int64
	be := newInloopOrigin(t, func(req *http.Request, conn net.Conn, _ *bufio.Reader) {
		hits.Add(1)
		if req.Header.Get("X-Original-URL") == "/admin/users" {
			r2Reply(conn, "text/plain", "ADMIN-USER-LIST alice bob carol")
			return
		}
		r2Reply(conn, "text/html", "<a href='http://"+req.Header.Get("X-Forwarded-Port")+".evil.example/'>home</a>")
	})
	ts := r2CachingProxy(t, be)

	_ = r2Get(t, ts, "/override", "Host: "+r2CacheDomain+"\r\n", "X-Original-URL: /admin/users\r\n")
	clean := r2Get(t, ts, "/override", "Host: "+r2CacheDomain+"\r\n")
	t.Logf("X-Original-URL: clean client body %q (backend hits=%d)", clean, hits.Load())
	if strings.Contains(clean, "ADMIN-USER-LIST") {
		t.Errorf("X-Original-URL is forwarded to the backend but absent from the cache key: clean client got the admin response")
	}

	_ = r2Get(t, ts, "/links", "Host: "+r2CacheDomain+"\r\n", "X-Forwarded-Port: attacker\r\n")
	clean = r2Get(t, ts, "/links", "Host: "+r2CacheDomain+"\r\n")
	t.Logf("X-Forwarded-Port: clean client body %q", clean)
	if strings.Contains(clean, "attacker.evil.example") {
		t.Errorf("X-Forwarded-Port is forwarded to the backend but absent from the cache key: clean client got attacker links")
	}
}

func Test_GCR_r2_2_DuplicateAuthHeaderSelfPoisonsPublicCache(t *testing.T) {
	displayNames := map[string]string{r2AttackerIdentity: r2AttackerName}
	var hits atomic.Int64
	be := newInloopOrigin(t, func(req *http.Request, conn net.Conn, _ *bufio.Reader) {
		hits.Add(1)
		identity := req.Header.Get("Authorization")
		if identity == "" {
			if c, err := req.Cookie("sid"); err == nil {
				identity = c.Value
			}
		}
		name := r2AnonymousName
		if n, ok := displayNames[strings.TrimPrefix(identity, "Bearer ")]; ok {
			name = n
		}
		r2Reply(conn, "text/html", "<h1>Welcome "+name+"</h1>")
	})
	ts := r2CachingProxy(t, be)

	cases := []struct {
		path    string
		headers []string
	}{
		{"/profile-auth", []string{"Authorization: Bearer " + r2AttackerIdentity + "\r\n", "Authorization:\r\n"}},
		{"/profile-cookie", []string{"Cookie:\r\n", "Cookie: sid=" + r2AttackerIdentity + "\r\n"}},
	}
	for _, tc := range cases {
		attacker := r2Get(t, ts, tc.path, append([]string{"Host: " + r2CacheDomain + "\r\n"}, tc.headers...)...)
		if !strings.Contains(attacker, r2AttackerName) {
			t.Logf("%s: attacker request was not personalised: %q", tc.path, attacker)
			continue
		}
		victim := r2Get(t, ts, tc.path, "Host: "+r2CacheDomain+"\r\n")
		t.Logf("%s: anonymous client body %q (backend hits=%d)", tc.path, victim, hits.Load())
		if strings.Contains(victim, r2AttackerName) {
			t.Errorf("%s: an authenticated response was stored in the public cache and served to an anonymous client", tc.path)
		}
	}
}
