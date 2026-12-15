//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
)

const (
	r2SmuggledRequestLine = "GET /smuggled HTTP/1.1"
	r2SmuggledTail        = r2SmuggledRequestLine + "\r\nHost: x\r\n\r\n"
	r2ConnClose           = "Connection: close\r\n"
	r2HostLine            = "Host: " + r2CacheDomain + "\r\n"
)

type r2SmuggleCase struct {
	name string
	raw  string
}

func r2SmuggleCases() []r2SmuggleCase {
	chunkedSmuggle := "5c\r\n" + r2SmuggledRequestLine + "\r\nContent-Length: 15\r\n\r\nx=1\r\n0\r\n\r\n"
	return []r2SmuggleCase{
		{"cl-te", "POST /a HTTP/1.1\r\n" + r2HostLine + "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n" + r2ConnClose + "\r\n0\r\n\r\n" + r2SmuggledTail},
		{"te-cl", "POST /a HTTP/1.1\r\n" + r2HostLine + "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n" + r2ConnClose + "\r\n" + chunkedSmuggle},
		{"te-space-before-colon", "POST /a HTTP/1.1\r\n" + r2HostLine + "Transfer-Encoding : chunked\r\nContent-Length: 4\r\n" + r2ConnClose + "\r\n" + chunkedSmuggle},
		{"te-xchunked", "POST /a HTTP/1.1\r\n" + r2HostLine + "Transfer-Encoding: xchunked\r\nContent-Length: 4\r\n" + r2ConnClose + "\r\n" + chunkedSmuggle},
		{"te-tab", "POST /a HTTP/1.1\r\n" + r2HostLine + "Transfer-Encoding:\tchunked\r\nContent-Length: 4\r\n" + r2ConnClose + "\r\n" + chunkedSmuggle},
		{"te-duplicate", "POST /a HTTP/1.1\r\n" + r2HostLine + "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n" + r2ConnClose + "\r\n" + chunkedSmuggle},
		{"te-chunked-then-identity", "POST /a HTTP/1.1\r\n" + r2HostLine + "Transfer-Encoding: chunked, identity\r\n" + r2ConnClose + "\r\n" + chunkedSmuggle},
		{"cl-duplicate-differ", "POST /a HTTP/1.1\r\n" + r2HostLine + "Content-Length: 5\r\nContent-Length: 44\r\n" + r2ConnClose + "\r\nhello" + r2SmuggledTail},
		{"cl-plus", "POST /a HTTP/1.1\r\n" + r2HostLine + "Content-Length: +5\r\n" + r2ConnClose + "\r\nhello" + r2SmuggledTail},
		{"cl-obs-fold", "POST /a HTTP/1.1\r\n" + r2HostLine + "Content-Length: 5\r\n 44\r\n" + r2ConnClose + "\r\nhello" + r2SmuggledTail},
		{"cl-comma-list", "POST /a HTTP/1.1\r\n" + r2HostLine + "Content-Length: 5, 44\r\n" + r2ConnClose + "\r\nhello" + r2SmuggledTail},
		{"bare-lf-everywhere", "POST /a HTTP/1.1\n" + "Host: " + r2CacheDomain + "\nContent-Length: 5\nConnection: close\n\nhello" + r2SmuggledTail},
		{"cr-inside-header-value", "GET /a HTTP/1.1\r\n" + r2HostLine + "X-A: v\rX-Injected: yes\r\n" + r2ConnClose + "\r\n"},
		{"nul-inside-header-value", "GET /a HTTP/1.1\r\n" + r2HostLine + "X-A: v\x00X-Injected: yes\r\n" + r2ConnClose + "\r\n"},
		{"host-duplicate", "GET /a HTTP/1.1\r\n" + r2HostLine + "Host: other.test\r\n" + r2ConnClose + "\r\n"},
		{"host-space-before-colon", "GET /a HTTP/1.1\r\nHost : " + r2CacheDomain + "\r\n" + r2ConnClose + "\r\n"},
		{"request-line-crlf-in-target", "GET /a%0d%0aX-Injected:%20yes HTTP/1.1\r\n" + r2HostLine + r2ConnClose + "\r\n"},
		{"absolute-form-other-host", "GET http://other.test/a HTTP/1.1\r\n" + r2HostLine + r2ConnClose + "\r\n"},
	}
}

func r2BackendRequests(captured string) []*http.Request {
	br := bufio.NewReader(strings.NewReader(captured))
	var out []*http.Request
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return out
		}
		_, _ = io.Copy(io.Discard, req.Body)
		out = append(out, req)
	}
}

func Test_GCR_r2_9_ClientToBackendSmugglingProbes(t *testing.T) {
	origin := r2NewCaptureOrigin(t)
	ts := newTestServer(t, testServerOptions{
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{Domain: r2CacheDomain, Backends: []BackendConfig{{Addr: origin.addr()}}})
		},
	})
	for _, tc := range r2SmuggleCases() {
		origin.mu.Lock()
		origin.seen = ""
		origin.mu.Unlock()
		wire := r2RawExchange(t, ts, tc.raw)
		seen := origin.captured()
		reqs := r2BackendRequests(seen)
		status := "-"
		if len(wire) >= 12 {
			status = wire[9:12]
		}
		smuggled := strings.Contains(seen, "\r\n"+r2SmuggledRequestLine) && !strings.HasPrefix(seen, r2SmuggledRequestLine) && len(reqs) > 1
		injected := strings.Contains(seen, "\r\nX-Injected:") || strings.Contains(seen, "\nX-Injected:")
		t.Logf("%-28s edge status=%s backend requests=%d injected=%v smuggled=%v backend saw %q", tc.name, status, len(reqs), injected, smuggled, seen)
		if len(reqs) > 1 || smuggled || injected {
			t.Errorf("%s: backend parsed %d requests (smuggled=%v injected=%v)", tc.name, len(reqs), smuggled, injected)
		}
	}
}
