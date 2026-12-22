//go:build linux && amd64

package core

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func ja4SpecHello() *ParsedClientHello {
	ch := &ParsedClientHello{
		LegacyVersion:     0x0303,
		CipherSuites:      []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		SupportedVersions: []uint16{0xfafa, 0x0304, 0x0303},
		ALPNProtos:        []string{"h2", "http/1.1"},
		SignatureSchemes:  []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
	ch.setExtensions(0x1a1a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015, 0xbaba)
	return ch
}

func (ch *ParsedClientHello) setExtensions(types ...uint16) {
	ch.extensionCount = copy(ch.extensionTypes[:], types)
}

func TestJA4MatchesSpecExamples(t *testing.T) {
	cases := []struct {
		name   string
		change func(ch *ParsedClientHello)
		want   string
	}{
		{"full example", func(ch *ParsedClientHello) {}, "t13d1516h2_8daaf6152771_e5627efa2ab1"},
		{"no signature algorithms", func(ch *ParsedClientHello) { ch.SignatureSchemes = nil }, "t13d1516h2_8daaf6152771_6d807ffa2a79"},
		{"only GREASE signature algorithms", func(ch *ParsedClientHello) { ch.SignatureSchemes = []uint16{0x0a0a} }, "t13d1516h2_8daaf6152771_6d807ffa2a79"},
		{"no ciphers", func(ch *ParsedClientHello) { ch.CipherSuites = nil }, "t13d0016h2_000000000000_e5627efa2ab1"},
		{"nothing at all", func(ch *ParsedClientHello) { *ch = ParsedClientHello{LegacyVersion: 0x0303} }, "t12i000000_000000000000_000000000000"},
		{"over 99 ciphers", func(ch *ParsedClientHello) { ch.CipherSuites = make([]uint16, 300) }, "t13d9916h2"},
	}
	for _, tc := range cases {
		ch := ja4SpecHello()
		tc.change(ch)
		if got := ch.ja4(); !strings.HasPrefix(got, tc.want) || len(got) != ja4Len {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestJA4ALPNAndVersion(t *testing.T) {
	alpn := map[string]string{
		"": "00", "h2": "h2", "http/1.1": "h1", "x": "xx",
		"\xab": "ab", "\x20": "20", "\xab\xcd": "ad", "\x20\x61": "21", "\x30\xab": "3b",
		"\x61\x20": "60", "\x30\x31\xab\xcd": "3d", "\x30\xab\xcd\x31": "01",
	}
	for proto, want := range alpn {
		if got := (&ParsedClientHello{ALPNProtos: []string{proto}}).ja4ALPN(); got != want {
			t.Errorf("ALPN %q: got %s, want %s", proto, got, want)
		}
	}
	for version, want := range map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x7f1c: "00"} {
		if got := (&ParsedClientHello{LegacyVersion: version}).ja4Version(); got != want {
			t.Errorf("version %#x: got %s, want %s", version, got, want)
		}
	}
}

func ja4TestServer(t *testing.T, enabled bool) *testServer {
	return newTestServer(t, testServerOptions{
		TLS:    true,
		Config: func(c *Config) { c.JA4Fingerprint = enabled },
		Routes: func(r *Router) {
			r.GET("/", func(req *Request, resp *Response) { resp.Status(200).String("ja4=" + req.JA4()) })
		},
	})
}

type sentConn struct {
	net.Conn
	sent []byte
}

func (c *sentConn) Write(p []byte) (int, error) {
	c.sent = append(c.sent, p...)
	return c.Conn.Write(p)
}

func ja4OverTLS(t *testing.T, ts *testServer, change func(*tls.Config)) (served, sent string) {
	t.Helper()
	raw, err := net.DialTimeout("tcp4", ts.addr, harnessIOTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(wallDeadline(harnessIOTimeout))
	rec := &sentConn{Conn: raw}
	cfg := ts.tlsConfig("http/1.1")
	change(cfg)
	conn := tls.Client(rec, cfg)
	br := bufio.NewReader(conn)
	for request := range 3 {
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+ts.domain+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		_, body := readH1Response(t, br, "GET")
		if got := strings.TrimPrefix(string(body), "ja4="); request > 0 && got != served {
			t.Fatalf("fingerprint changed within a connection: %s then %s", served, got)
		} else {
			served = got
		}
	}
	const recordHeaderLen = 5
	var hello ParsedClientHello
	first := rec.sent[recordHeaderLen : recordHeaderLen+(int(rec.sent[3])<<8|int(rec.sent[4]))]
	if err := ParseClientHello(first, &hello); err != nil {
		t.Fatal(err)
	}
	return served, hello.ja4()
}

func TestJA4ReachesHandlers(t *testing.T) {
	ts := ja4TestServer(t, true)
	cases := []struct {
		name, prefix string
		change       func(*tls.Config)
	}{
		{"TLS 1.3", "t13d", func(c *tls.Config) {}},
		{"TLS 1.2", "t12d", func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }},
		{"hello retry", "t13d", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP256} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			served, sent := ja4OverTLS(t, ts, tc.change)
			if served != sent || !strings.HasPrefix(served, tc.prefix) || !strings.Contains(served, "h1_") {
				t.Fatalf("handler saw %q, the client's first hello is %q", served, sent)
			}
		})
	}
}

func TestJA4OverH2(t *testing.T) {
	ts := ja4TestServer(t, true)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: ts.tlsConfig("h2"), ForceAttemptHTTP2: true}, Timeout: harnessIOTimeout}
	defer client.CloseIdleConnections()
	for range 3 {
		resp, err := client.Get("https://" + ts.addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 || !strings.HasPrefix(string(body), "ja4=t13") || !strings.Contains(string(body), "h2_") {
			t.Fatalf("HTTP/%d answered %q", resp.ProtoMajor, body)
		}
	}
}

func TestJA4OffByDefault(t *testing.T) {
	if served, _ := ja4OverTLS(t, ja4TestServer(t, false), func(*tls.Config) {}); served != "" {
		t.Fatalf("fingerprint %q without JA4Fingerprint set", served)
	}
}

func BenchmarkJA4(b *testing.B) {
	ch := ja4SpecHello()
	b.ReportAllocs()
	for b.Loop() {
		ch.ja4()
	}
}
