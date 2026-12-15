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

const gcrG4b2Domain = "poison.test"
const gcrG4b2AttackerHost = "poison.test:x';alert(1);"

func gcrG4b2Get(t *testing.T, pe *ProxyEngine, host string) string {
	t.Helper()
	req := &Request{Method: "GET", Host: host, Path: "/home", RemoteAddr: "127.0.0.1:40000"}
	resp := &Response{}
	resp.Reset()
	if !pe.Handle(req, resp) || resp.StatusCode != 200 {
		t.Fatalf("Handle host=%q status %d body %q", host, resp.StatusCode, resp.transmittedBodyBytes())
	}
	return string(resp.transmittedBodyBytes())
}

func Test_GCR_g4b_2_CacheKeyIgnoresForwardedHostPort(t *testing.T) {
	o := newInloopOrigin(t, func(req *http.Request, conn net.Conn, br *bufio.Reader) {
		_, _ = io.Copy(io.Discard, req.Body)
		body := "<a href=\"//" + req.Header.Get("X-Forwarded-Host") + "/login\">login</a>"
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	})
	pe := NewProxyEngine()
	pe.Cache = NewProxyCache(DefaultProxyCacheConfig())
	pe.AddDomain(DomainConfig{Domain: gcrG4b2Domain, Backends: []BackendConfig{{Addr: o.addr()}}})
	t.Cleanup(pe.Stop)

	attacker := gcrG4b2Get(t, pe, gcrG4b2AttackerHost)
	if !strings.Contains(attacker, "alert(1)") {
		t.Fatalf("setup: attacker request did not reach origin with the crafted authority: %q", attacker)
	}
	victim := gcrG4b2Get(t, pe, gcrG4b2Domain)
	if strings.Contains(victim, "alert(1)") {
		t.Fatalf("victim with clean Host received the response built for the attacker authority: %q", victim)
	}
}
