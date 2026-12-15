//go:build linux && amd64

package core

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	r2QuietGap          = 100 * time.Millisecond
	r2StallRequestLimit = 300 * time.Millisecond
	r2StallCeiling      = 1500 * time.Millisecond
	r2TruncatedPrefix   = "PARTIAL-"
)

type r2CaptureOrigin struct {
	ln   net.Listener
	mu   sync.Mutex
	seen string
}

func r2NewCaptureOrigin(t testing.TB) *r2CaptureOrigin {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &r2CaptureOrigin{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var all []byte
				buf := make([]byte, 4096)
				for {
					_ = c.SetReadDeadline(wallDeadline(r2QuietGap))
					n, rerr := c.Read(buf)
					all = append(all, buf[:n]...)
					if rerr != nil {
						break
					}
				}
				o.mu.Lock()
				o.seen += string(all)
				o.mu.Unlock()
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(c)
		}
	}()
	return o
}

func (o *r2CaptureOrigin) addr() string { return o.ln.Addr().String() }

func (o *r2CaptureOrigin) captured() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.seen
}

func Test_GCR_r2_4_UpstreamClientForwardsCRLFInPathAndHeaders(t *testing.T) {
	cases := []struct {
		name string
		req  UpstreamRequest
	}{
		{"path", UpstreamRequest{Path: "/ok HTTP/1.1\r\nX-Injected: yes\r\n\r\nGET /smuggled"}},
		{"header-value", UpstreamRequest{Path: "/ok", Headers: [][2]string{{"X-Trace", "abc\r\nX-Injected: yes"}}}},
		{"header-name", UpstreamRequest{Path: "/ok", Headers: [][2]string{{"X-Trace: abc\r\nX-Injected", "yes"}}}},
	}
	for _, tc := range cases {
		o := r2NewCaptureOrigin(t)
		client, err := NewUpstreamClient(UpstreamConfig{Loops: 1})
		if err != nil {
			t.Fatal(err)
		}
		req := tc.req
		req.Scheme, req.Authority, req.Method = "http", o.addr(), "GET"
		_, doErr := client.Do(&req)
		client.Close()
		seen := o.captured()
		injected := strings.Contains(seen, "\r\nX-Injected: yes\r\n") || strings.Contains(seen, "\r\nGET /smuggled")
		t.Logf("%s: Do err=%v origin saw %q", tc.name, doErr, seen)
		if injected {
			t.Errorf("%s: CR/LF supplied in the upstream request reached the origin as separate header or request lines", tc.name)
		}
	}
}

func Test_GCR_r2_4_H2OriginThatNeverSpeaksHangsDoPastRequestTimeout(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	var heldMu sync.Mutex
	t.Cleanup(func() {
		_ = ln.Close()
		heldMu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		heldMu.Unlock()
	})
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			heldMu.Lock()
			held = append(held, c)
			heldMu.Unlock()
		}
	}()
	addr := ln.Addr().String()

	type outcome struct {
		returned bool
		err      error
	}
	run := func(h2 bool) outcome {
		client, nerr := NewUpstreamClient(UpstreamConfig{Loops: 1, RequestTimeout: r2StallRequestLimit, DialTimeout: r2StallRequestLimit})
		if nerr != nil {
			t.Fatal(nerr)
		}
		done := make(chan error, 1)
		go func() {
			_, derr := client.Do(&UpstreamRequest{Scheme: "https", Authority: addr, Method: "GET", Path: "/", SkipVerify: true, H2: h2})
			done <- derr
		}()
		select {
		case derr := <-done:
			go client.Close()
			return outcome{true, derr}
		case <-turbo.After(r2StallCeiling):
			return outcome{false, nil}
		}
	}
	control := run(false)
	t.Logf("control, H1 over TLS to a silent origin: returned=%v err=%v", control.returned, control.err)
	if !control.returned {
		t.Fatalf("control inconclusive: the H1 request did not time out within %v", r2StallCeiling)
	}
	attack := run(true)
	t.Logf("attack, H2 over TLS to a silent origin: returned=%v err=%v", attack.returned, attack.err)
	if !attack.returned {
		t.Errorf("Do(H2) is still blocked %v after a %v RequestTimeout against an origin that never answers the handshake", r2StallCeiling, r2StallRequestLimit)
	}
}

func r2SelfSignedCert(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func Test_GCR_r2_4_HTTPRouteHTTPSSchemeIsDowngradedToCleartext(t *testing.T) {
	o := newProxyFixRecordingOrigin(t)
	_, _, httpAddr := proxyFixStartTLS(t, Config{MaxConnsPerIP: -1}, func(s *Server) {
		s.SetHTTPRoutes([]HTTPRoute{{PathPrefix: "/secure/", Backend: "https://" + o.addr()}})
	})
	c, err := net.DialTimeout("tcp4", httpAddr, harnessIOTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(wallDeadline(harnessIOTimeout))
	_, _ = io.WriteString(c, "GET /secure/token HTTP/1.1\r\nHost: "+proxyFixTLSDomain+"\r\nAuthorization: Bearer s3cret\r\n\r\n")
	line, _ := bufio.NewReader(c).ReadString('\n')
	seen := o.requests()
	t.Logf("response line %q; cleartext origin saw %d request(s)", strings.TrimSpace(line), len(seen))
	if len(seen) > 0 {
		t.Errorf("Backend %q was contacted in cleartext (it carried Authorization=%q)", "https://"+o.addr(), seen[0].headers.Get("Authorization"))
	}
}

func r2TLSEOFBackend(t testing.TB, body string, closeNotify bool) (string, *atomic.Int64) {
	t.Helper()
	cert := r2SelfSignedCert(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	hits := &atomic.Int64{}
	go func() {
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
				_ = tc.SetDeadline(wallDeadline(harnessIOTimeout))
				buf := make([]byte, 4096)
				if _, rerr := tc.Read(buf); rerr != nil {
					_ = raw.Close()
					return
				}
				hits.Add(1)
				_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n" + body))
				if closeNotify {
					_ = tc.Close()
					return
				}
				_ = raw.Close()
			}(raw)
		}
	}()
	return ln.Addr().String(), hits
}

func r2TLSBackendProxy(t testing.TB, backendAddr string) *testServer {
	t.Helper()
	return newTestServer(t, testServerOptions{
		Setup: func(s *Server) {
			s.AddProxyDomain(DomainConfig{
				Domain:   r2CacheDomain,
				Backends: []BackendConfig{{Addr: backendAddr, TLS: true, TLSSkipVerify: true}},
			})
		},
	})
}

func r2ParseWire(t *testing.T, wire string) (status int, body string, bodyErr error) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(wire)), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("response head unparsable: %v (wire %q)", err, wire)
	}
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

func Test_GCR_r2_4_TLSTruncationWithoutCloseNotifyIsServedAsComplete(t *testing.T) {
	addr, hits := r2TLSEOFBackend(t, r2TruncatedPrefix, false)
	ts := r2TLSBackendProxy(t, addr)
	wire := r2RawExchange(t, ts, "GET /report HTTP/1.1\r\nHost: "+r2CacheDomain+"\r\nConnection: close\r\n\r\n")
	status, body, bodyErr := r2ParseWire(t, wire)
	t.Logf("client wire=%q status=%d body=%q bodyErr=%v (backend hits=%d)", wire, status, body, bodyErr, hits.Load())
	if status == 200 && body == r2TruncatedPrefix && bodyErr == nil {
		t.Errorf("a response cut off by a bare TCP FIN without close_notify reached the client as a complete 200 with a cleanly terminated body")
	}
}

func Test_GCR_r2_4_TLSCloseNotifyAfterCompleteBodyFailsTheRequest(t *testing.T) {
	const complete = "COMPLETE-BODY"
	addr, hits := r2TLSEOFBackend(t, complete, true)
	ts := r2TLSBackendProxy(t, addr)
	wire := r2RawExchange(t, ts, "GET /report HTTP/1.1\r\nHost: "+r2CacheDomain+"\r\nConnection: close\r\n\r\n")
	status, body, bodyErr := r2ParseWire(t, wire)
	t.Logf("client wire=%q status=%d body=%q bodyErr=%v (backend hits=%d)", wire, status, body, bodyErr, hits.Load())
	if status != 200 || body != complete || bodyErr != nil {
		t.Errorf("a complete EOF-delimited https response ended with a proper close_notify but the client got status=%d body=%q err=%v", status, body, bodyErr)
	}
}
