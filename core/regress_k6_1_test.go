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
)

const (
	gcrK6Domain     = "origin.test"
	gcrK6JunkHost   = "origin.test:x';alert(1);"
	gcrK6NumPort    = "origin.test:8443"
	gcrK6CommaHost  = "origin.test:80,evil.example"
	gcrK6BadCharset = "origin.test:x<b>"
)

type gcrK6Origin struct {
	ln   net.Listener
	hits atomic.Int64
}

func newGCRK6Origin(t *testing.T) *gcrK6Origin {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	o := &gcrK6Origin{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					o.hits.Add(1)
					body := fmt.Sprintf("Host=[%s] XFH=[%s] Fwd=[%s]", req.Host, req.Header.Get("X-Forwarded-Host"), req.Header.Get("Forwarded"))
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				}
			}()
		}
	}()
	return o
}

func gcrK6Server(t *testing.T, o *gcrK6Origin, preserveHost bool) string {
	t.Helper()
	_, addr := proxyFixStart(t, Config{}, []DomainConfig{{
		Domain:       gcrK6Domain,
		PreserveHost: preserveHost,
		Backends:     []BackendConfig{{Addr: o.ln.Addr().String()}},
	}}, func(s *Server) { s.SetProxyCache(DefaultProxyCacheConfig()) })
	return addr
}

func gcrK6Get(t *testing.T, addr, host, path string) (int, string) {
	t.Helper()
	resp, body := proxyFixRoundTrip(t, addr, proxyFixGet(host, path))
	return resp.StatusCode, body
}

func Test_GCR_k6_1_H1InLoopPoison(t *testing.T) {
	o := newGCRK6Origin(t)
	addr := gcrK6Server(t, o, false)

	st, attacker := gcrK6Get(t, addr, gcrK6JunkHost, "/home")
	t.Logf("attacker junk-port Host -> %d %q (origin hits %d)", st, attacker, o.hits.Load())
	st, victim := gcrK6Get(t, addr, gcrK6Domain, "/home")
	t.Logf("clean Host -> %d %q (origin hits %d)", st, victim, o.hits.Load())
	if strings.Contains(victim, "alert(1)") {
		t.Errorf("POISONED: clean request received attacker-derived body: %q", victim)
	}
}

func Test_GCR_k6_2_H1NumericPortAndComma(t *testing.T) {
	o := newGCRK6Origin(t)
	addr := gcrK6Server(t, o, false)

	_, a := gcrK6Get(t, addr, gcrK6NumPort, "/num")
	_, v := gcrK6Get(t, addr, gcrK6Domain, "/num")
	t.Logf("numeric port first: %q ; clean afterwards: %q", a, v)
	if strings.Contains(v, "8443") {
		t.Errorf("numeric port poisoned the clean key: %q", v)
	}

	_, a = gcrK6Get(t, addr, gcrK6CommaHost, "/comma")
	_, v = gcrK6Get(t, addr, gcrK6Domain, "/comma")
	t.Logf("comma host first: %q ; clean afterwards: %q", a, v)
	if strings.Contains(v, "evil.example") {
		t.Errorf("comma host poisoned the clean key: %q", v)
	}
}

func Test_GCR_k6_3_H1RejectsBadCharset(t *testing.T) {
	o := newGCRK6Origin(t)
	addr := gcrK6Server(t, o, false)
	st, body := gcrK6Get(t, addr, gcrK6BadCharset, "/bad")
	t.Logf("angle-bracket Host -> %d %q (origin hits %d)", st, body, o.hits.Load())
	if o.hits.Load() != 0 {
		t.Errorf("angle-bracket Host reached the origin")
	}
}

func Test_GCR_k6_4_H1PreserveHostBackendHost(t *testing.T) {
	o := newGCRK6Origin(t)
	addr := gcrK6Server(t, o, true)
	_, a := gcrK6Get(t, addr, gcrK6JunkHost, "/ph")
	t.Logf("PreserveHost=true attacker -> %q", a)
}

func Test_GCR_k6_5_H2InLoopPoison(t *testing.T) {
	o := newGCRK6Origin(t)
	addr := gcrK6Server(t, o, false)
	c := proxyFixH2cDial(t, addr)
	defer c.Close()

	if _, err := c.Write(proxyFixH2Request(1, "GET", gcrK6JunkHost, "/h2")); err != nil {
		t.Fatalf("write: %v", err)
	}
	attacker := c.readBody(t, 1)
	if _, err := c.Write(proxyFixH2Request(3, "GET", gcrK6Domain, "/h2")); err != nil {
		t.Fatalf("write: %v", err)
	}
	victim := c.readBody(t, 3)
	t.Logf("h2 attacker -> %q ; h2 clean -> %q (origin hits %d)", attacker, victim, o.hits.Load())
	if strings.Contains(victim, "alert(1)") {
		t.Errorf("POISONED over h2: %q", victim)
	}
}
