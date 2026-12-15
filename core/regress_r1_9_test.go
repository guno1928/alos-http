//go:build linux && amd64

package core

import (
	"bufio"
	"net/http"
	"testing"
)

func answeredWhileHeldOpen(t *testing.T, ts *testServer, conns int) int {
	t.Helper()
	held := make([]*bufio.Reader, 0, conns)
	writers := make([]interface{ Write([]byte) (int, error) }, 0, conns)
	for i := 0; i < conns; i++ {
		c := ts.dial(t)
		held = append(held, bufio.NewReader(c))
		writers = append(writers, c)
	}
	answered := 0
	for i := range held {
		if _, err := writers[i].Write([]byte("GET /x HTTP/1.1\r\nHost: h\r\n\r\n")); err != nil {
			continue
		}
		if resp, err := http.ReadResponse(held[i], &http.Request{Method: "GET"}); err == nil && resp.StatusCode == 200 {
			answered++
		}
	}
	return answered
}

func Test_GCR_r1_9_MaxConnsPerIPNotEnforcedForUntrustedPeerWhenTrustedProxiesSet(t *testing.T) {
	const perIPLimit = 2
	const attempts = 8
	routes := func(r *Router) { r.GET("/x", func(req *Request, resp *Response) { resp.String("ok") }) }
	plain := newTestServer(t, testServerOptions{Routes: routes, Config: func(c *Config) { c.MaxConnsPerIP = perIPLimit }})
	baseline := answeredWhileHeldOpen(t, plain, attempts)
	t.Logf("no TrustedProxies: %d of %d simultaneous connections served (MaxConnsPerIP=%d)", baseline, attempts, perIPLimit)
	if baseline > perIPLimit {
		t.Skipf("baseline limiter not effective in this environment: %d", baseline)
	}
	trusted := newTestServer(t, testServerOptions{Routes: routes, Config: func(c *Config) {
		c.MaxConnsPerIP = perIPLimit
		c.TrustedProxies = []string{"10.0.0.0/8"}
	}})
	got := answeredWhileHeldOpen(t, trusted, attempts)
	t.Logf("TrustedProxies=[10.0.0.0/8], attacker is 127.0.0.1 (not trusted): %d of %d simultaneous connections served", got, attempts)
	if got > perIPLimit {
		t.Fatalf("MaxConnsPerIP=%d not enforced once TrustedProxies is set: %d simultaneous connections from one untrusted peer were served", perIPLimit, got)
	}
}
