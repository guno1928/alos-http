//go:build linux && amd64

package core

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type k3Transport struct {
	name string
	tls  bool
	alpn string
}

var k3Transports = []k3Transport{
	{"plain-h1", false, "http/1.1"},
	{"tls-h1", true, "http/1.1"},
	{"tls-h2", true, "h2"},
}

func k3Get(t *testing.T, ts *testServer, c *http.Client, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", ts.url("/"), nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	b := make([]byte, 64)
	n, _ := resp.Body.Read(b)
	resp.Body.Close()
	return resp, string(b[:n])
}

func Test_GCR_k3_1_RouteLimit(t *testing.T) {
	for _, tr := range k3Transports {
		t.Run(tr.name, func(t *testing.T) {
			var calls atomic.Int64
			ts := newTestServer(t, testServerOptions{TLS: tr.tls, Routes: func(r *Router) {
				r.GET("/", func(req *Request, resp *Response) {
					calls.Add(1)
					resp.Status(200).String("ok")
				}).Limit(3, time.Minute)
			}})
			startup := calls.Load()
			c := ts.client(t, tr.alpn)
			limited := 0
			proto := 0
			for i := 0; i < 8; i++ {
				resp, _ := k3Get(t, ts, c, nil)
				proto = resp.ProtoMajor
				if resp.StatusCode == 429 {
					limited++
				}
			}
			t.Logf("%s: protoMajor=%d startupCalls=%d totalCalls=%d 429s=%d", tr.name, proto, startup, calls.Load(), limited)
			if limited == 0 {
				t.Errorf("%s: Limit(3,minute) never produced 429 in 8 requests", tr.name)
			}
		})
	}
}

func Test_GCR_k3_2_GroupMiddlewareDeny(t *testing.T) {
	deny := func(next HandlerFunc) HandlerFunc {
		return func(req *Request, resp *Response) {
			if req.Header("X-Deny") != "" {
				resp.Status(403).String("denied")
				return
			}
			next(req, resp)
		}
	}
	for _, tr := range k3Transports {
		t.Run(tr.name, func(t *testing.T) {
			ts := newTestServer(t, testServerOptions{TLS: tr.tls, Routes: func(r *Router) {
				g := r.Group("", deny)
				g.GET("/", func(req *Request, resp *Response) { resp.Status(200).String("secret") })
			}})
			c := ts.client(t, tr.alpn)
			resp, body := k3Get(t, ts, c, map[string]string{"X-Deny": "1"})
			t.Logf("%s: protoMajor=%d status=%d body=%q", tr.name, resp.ProtoMajor, resp.StatusCode, body)
			if resp.StatusCode != 403 {
				t.Errorf("%s: group middleware deny bypassed: status %d body %q", tr.name, resp.StatusCode, body)
			}
		})
	}
}

func Test_GCR_k3_3_SetCookieShared(t *testing.T) {
	for _, tr := range k3Transports {
		t.Run(tr.name, func(t *testing.T) {
			var n atomic.Int64
			ts := newTestServer(t, testServerOptions{TLS: tr.tls, Routes: func(r *Router) {
				r.GET("/", func(req *Request, resp *Response) {
					resp.SetHeader("Set-Cookie", "sid="+string(rune('a'+n.Add(1)))+"; Path=/")
					resp.Status(200).String("ok")
				})
			}})
			c1 := ts.client(t, tr.alpn)
			c2 := ts.client(t, tr.alpn)
			a, _ := k3Get(t, ts, c1, nil)
			b, _ := k3Get(t, ts, c2, nil)
			t.Logf("%s: A=%q B=%q handlerCalls=%d", tr.name, a.Header.Get("Set-Cookie"), b.Header.Get("Set-Cookie"), n.Load())
			if a.Header.Get("Set-Cookie") == b.Header.Get("Set-Cookie") {
				t.Errorf("%s: two clients got identical Set-Cookie", tr.name)
			}
		})
	}
}
