//go:build linux && amd64

package core

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProxyCacheHonoursOriginLifetime(t *testing.T) {
	cases := []struct {
		header string
		want   time.Duration
	}{
		{"", 5 * time.Minute},
		{"public", 5 * time.Minute},
		{"max-age=0, must-revalidate", 0},
		{"public, max-age=1", time.Second},
		{"max-age=0, s-maxage=30", 30 * time.Second},
		{"s-maxage=30, max-age=0", 30 * time.Second},
		{"max-age=junk", 0},
		{"max-age=86400", 5 * time.Minute},
		{`Max-Age="60"`, time.Minute},
	}
	pc := NewProxyCache(ProxyCacheConfig{})
	defer pc.Stop()
	for _, tc := range cases {
		headers := [][2]string{{"Cache-Control", tc.header}}
		ttl, ok := pc.shouldCache(pc.config.Load(), "GET", "/", 200, headers)
		if ok != (tc.want > 0) || ttl != tc.want {
			t.Errorf("%q: ttl %v cache %v, want %v", tc.header, ttl, ok, tc.want)
		}
	}
	rule := &ProxyCacheConfig{DefaultMaxAge: time.Minute, Rules: []CacheRule{{MaxAge: time.Hour}}}
	if ttl, ok := pc.shouldCache(rule, "GET", "/", 200, [][2]string{{"cache-control", "max-age=0"}}); !ok || ttl != time.Hour {
		t.Errorf("explicit rule: ttl %v cache %v, want 1h", ttl, ok)
	}
}

func TestProxyCacheUpdateConfigAppliesDefaults(t *testing.T) {
	pc := NewProxyCache(ProxyCacheConfig{})
	defer pc.Stop()
	pc.UpdateConfig(ProxyCacheConfig{PreCompress: true})
	got, want := *pc.config.Load(), DefaultProxyCacheConfig()
	if got.MaxTotalBytes != want.MaxTotalBytes || got.MaxEntries != want.MaxEntries || got.MaxEntrySize != want.MaxEntrySize {
		t.Fatalf("UpdateConfig stored %+v, want defaults %+v", got, want)
	}
}

func TestStaticServesPercentEncodedNames(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"sp ace.txt", "ünï.txt", "100%.txt", "a?b.txt", "plus+.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	handler := Static("/s", StaticConfig{Root: dir, Browse: true})
	fetch := func(path string) *Response {
		resp := &Response{}
		resp.Reset()
		handler(&Request{Method: "GET", Path: path}, resp)
		return resp
	}
	served := map[string]string{
		"/s/sp%20ace.txt": "sp ace.txt", "/s/%C3%BCn%C3%AF.txt": "ünï.txt", "/s/100%25.txt": "100%.txt",
		"/s/a%3Fb.txt": "a?b.txt", "/s/plus+.txt": "plus+.txt",
	}
	for path, want := range served {
		if resp := fetch(path); resp.StatusCode != 200 || string(resp.transmittedBodyBytes()) != want {
			t.Errorf("%s: status %d body %q, want %q", path, resp.StatusCode, resp.transmittedBodyBytes(), want)
		}
	}
	for _, path := range []string{"/s/%2e%2e/secret", "/s/..%2fsecret", "/s/a%00b", "/s/%2ehidden", "/s/%zz", "/s/%5c..%5cx"} {
		if resp := fetch(path); resp.StatusCode != 400 {
			t.Errorf("%s: status %d, want 400", path, resp.StatusCode)
		}
	}
	listing := string(fetch("/s/").transmittedBodyBytes())
	for path := range served {
		if !strings.Contains(listing, `href="`+path+`"`) {
			t.Errorf("listing has no working link for %s", path)
		}
	}
}

func TestACMETriesWhenMachineHasNoPublicAddress(t *testing.T) {
	ai := &acmeIntegration{}
	ai.localIPs.Store(&[]net.IP{})
	if !ai.domainPointsHere("localhost") {
		t.Fatal("a machine behind NAT never requests its certificate")
	}
	ai.localIPs.Store(&[]net.IP{net.IPv4(203, 0, 113, 9)})
	if ai.domainPointsHere("localhost") {
		t.Fatal("a domain that resolves elsewhere must not request a certificate")
	}
}

func TestCompressSkipsAlreadyCompressedTypes(t *testing.T) {
	body := []byte(strings.Repeat("compressible ", 1000))
	for contentType, want := range map[string]bool{
		"image/jpeg": false, "image/PNG": false, "video/mp4": false, "font/woff2": false, "application/zip": false,
		"image/svg+xml": true, "text/html": true, "application/json": true, "font/ttf": true, "": true,
	} {
		for _, viaHeader := range []bool{false, true} {
			resp := &Response{}
			resp.Reset()
			Compress(CompressConfig{})(func(_ *Request, w *Response) {
				w.Bytes(body)
				w.ContentType = contentType
				if viaHeader {
					w.ContentType = ""
					w.SetHeader("Content-Type", contentType)
				}
			})(&Request{Method: "GET", Headers: [][2]string{{"accept-encoding", "gzip"}}}, resp)
			if got := responseHasHeader(resp.Headers, "content-encoding"); got != want {
				t.Errorf("%q (header %v): compressed %v, want %v", contentType, viaHeader, got, want)
			}
		}
	}
}

func TestRateLimitKeysDoNotPinRequestMemory(t *testing.T) {
	const clients, arena = 2000, 16 << 10
	limited := RateLimitMiddleware(RateLimitMiddlewareConfig{MaxRequests: 5, KeyFunc: func(q *Request) string { return q.RemoteAddr }})(func(*Request, *Response) {})
	heap := func() uint64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	before := heap()
	for i := range clients {
		chunk := make([]byte, arena)
		n := copy(chunk, "client-"+strconv.Itoa(i))
		resp := &Response{}
		resp.Reset()
		limited(&Request{RemoteAddr: UnsafeString(chunk[:n])}, resp)
	}
	if grown := int64(heap()) - int64(before); grown > clients*arena/8 {
		t.Fatalf("%d clients keep %d KB alive, their request buffers are pinned", clients, grown>>10)
	}
	runtime.KeepAlive(limited)
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestLogRequestsCoversBothProtocolsAndIsOffByDefault(t *testing.T) {
	if DefaultConfig().LogRequests {
		t.Fatal("request logging must be opt-in")
	}
	var out lockedBuffer
	addr := startH2FixServer(t, func(c *Config) {
		c.LogRequests = true
		c.Logger = slog.New(slog.NewTextHandler(&out, nil))
	}, func(s *Server) {
		s.Router.GET("/", func(_ *Request, w *Response) { w.String("ok") })
	})
	for _, http2 := range []bool{false, true} {
		transport := &http.Transport{Protocols: new(http.Protocols)}
		transport.Protocols.SetHTTP1(!http2)
		transport.Protocols.SetUnencryptedHTTP2(http2)
		resp, err := (&http.Client{Transport: transport}).Get("http://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		transport.CloseIdleConnections()
	}
	for _, want := range []string{"proto=HTTP/1.1 method=GET path=/", "proto=HTTP/2 method=GET path=/"} {
		if n := strings.Count(out.String(), want); n != 1 {
			t.Errorf("%q logged %d times, want once", want, n)
		}
	}
}

func TestFullSessionStoreEvictsWithoutBlockingSaves(t *testing.T) {
	const capacity = 20_000
	store := NewMemorySessionStoreWithMaxEntries(capacity)
	for i := range 3 * capacity {
		store.Save("s"+strconv.Itoa(i), map[string]any{"n": i}, 60)
		if n := store.tracked.Load(); n > capacity {
			t.Fatalf("store tracks %d sessions, cap %d", n, capacity)
		}
	}
	waitForPool(t, "background eviction", func() bool { return !store.evicting.Load() })
	if drift := store.tracked.Load() - int64(store.entries.Len()); drift != 0 {
		t.Fatalf("tracked count drifted by %d", drift)
	}
	if _, ok := store.Get("s" + strconv.Itoa(3*capacity-1)); !ok {
		t.Fatal("the newest session was evicted")
	}
}

func TestHTTPRedirectAnswersRequestsWithUnreadBytes(t *testing.T) {
	s := New(Config{Addr: ":8443", HTTPAddr: "-"})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleHTTPRedirect(conn)
		}
	}()
	requests := map[string]string{
		"8 KB cookies":  "GET /a HTTP/1.1\r\nHost: good.test\r\nCookie: " + strings.Repeat("c", 8000) + "\r\n\r\n",
		"60 KB cookies": "GET /a HTTP/1.1\r\nHost: good.test\r\nCookie: " + strings.Repeat("c", 60000) + "\r\n\r\n",
		"unread body":   "POST /a HTTP/1.1\r\nHost: good.test\r\nContent-Length: 100000\r\n\r\n" + strings.Repeat("b", 100000),
	}
	for name, raw := range requests {
		t.Run(name, func(t *testing.T) {
			for range 20 {
				conn, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = io.WriteString(conn, raw)
				got, err := io.ReadAll(conn)
				conn.Close()
				if err != nil || !strings.Contains(string(got), "https://good.test:8443/a") {
					t.Fatalf("reply %.80q err %v, want a redirect", got, err)
				}
			}
		})
	}
}
