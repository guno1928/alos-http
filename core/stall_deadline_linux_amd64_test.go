//go:build linux && amd64

package core

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	stallTimeout    = 300 * time.Millisecond
	stallDripEvery  = 100 * time.Millisecond
	stallCeiling    = stallTimeout + 2*epollSweepIntervalMs*time.Millisecond + time.Second
	stallBigBody    = 4 << 20
	stallHealthyFor = 2500 * time.Millisecond
)

type stallCase struct {
	name  string
	first string
	drip  string
}

func startStallServer(t *testing.T, overTLS bool) string {
	big := make([]byte, stallBigBody)
	return startH2FixServer(t, func(c *Config) {
		c.ReadTimeout, c.WriteTimeout, c.IdleTimeout = stallTimeout, stallTimeout, time.Minute
		c.MaxBodySize = 1 << 20
		if overTLS {
			c.PlainHTTP = false
			c.Certs = []CertConfig{{Domain: h2FixAuthority, Source: CertSelfSigned}}
		}
	}, func(s *Server) {
		s.Router.GET("/", func(_ *Request, w *Response) { w.String("ok") })
		s.Router.POST("/", func(q *Request, w *Response) { w.String("ok") })
		s.Router.GET("/big", func(_ *Request, w *Response) { w.BytesNoCopy(big) })
		s.Router.GET("/stream", func(_ *Request, w *Response) {
			sw := w.EnsureStreamWriter()
			_ = sw.WriteHeader(200, nil, "text/plain")
			w.SetStreamer(sw)
			for off := 0; off < len(big); off += h2StreamPendingCap {
				if sw.WriteChunk(big[off:off+h2StreamPendingCap]) != nil {
					return
				}
			}
			_ = sw.Close()
		})
	})
}

func dialStall(t *testing.T, addr string, tlsVersion uint16, alpn string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if tlsVersion == 0 {
		return conn
	}
	secured := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: h2FixAuthority,
		MinVersion: tlsVersion, MaxVersion: tlsVersion, NextProtos: []string{alpn}})
	if err := secured.Handshake(); err != nil {
		t.Fatal(err)
	}
	return secured
}

func h2StallFrame(typ, flags byte, streamID uint32, payload []byte) string {
	return string(appendH2Frame(nil, typ, flags, streamID, payload))
}

func h2StallOpening(headerFlags byte, method, path string) string {
	return string(H2ClientPreface[:]) + h2StallFrame(H2FrameSettings, 0, 0, nil) +
		h2StallFrame(H2FrameHeaders, headerFlags, 1, h2FixRequestBlock(method, path))
}

func stallReleased(conn net.Conn, isH2 bool) <-chan struct{} {
	released := make(chan struct{})
	go func() {
		defer close(released)
		if !isH2 {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		for {
			var head [h2FrameHeaderLen]byte
			if _, err := io.ReadFull(conn, head[:]); err != nil {
				return
			}
			length := int64(head[0])<<16 | int64(head[1])<<8 | int64(head[2])
			if _, err := io.CopyN(io.Discard, conn, length); err != nil {
				return
			}
			if head[3] == H2FrameRSTStream && binary.BigEndian.Uint32(head[5:]) == 1 {
				return
			}
		}
	}()
	return released
}

func requireStallReleased(t *testing.T, conn net.Conn, isH2 bool, tc stallCase) {
	t.Helper()
	if _, err := io.WriteString(conn, tc.first); err != nil {
		t.Fatal(err)
	}
	released := stallReleased(conn, isH2)
	deadline := turbo.NewTimer(stallCeiling)
	defer deadline.Stop()
	drip := turbo.NewTicker(stallDripEvery)
	defer drip.Stop()
	for {
		select {
		case <-released:
			return
		case <-deadline.C:
			t.Fatalf("still held %v after a %v timeout", stallCeiling, stallTimeout)
		case <-drip.C:
			_, _ = io.WriteString(conn, tc.drip)
		}
	}
}

func TestStalledPeersAreReleasedOnEveryProtocol(t *testing.T) {
	plain, secure := startStallServer(t, false), startStallServer(t, true)
	const h1Post = "POST / HTTP/1.1\r\nHost: x\r\n"
	h1 := []stallCase{
		{"silent", "", ""},
		{"header silence", "GET / HTTP/1.1\r\nHost: x\r\nA: ", ""},
		{"header drip", "GET / HTTP/1.1\r\nHost: x\r\nA: ", "a"},
		{"body silence", h1Post + "Content-Length: 1000\r\n\r\n", ""},
		{"body drip", h1Post + "Content-Length: 1000\r\n\r\n", "a"},
		{"chunked drip", h1Post + "Transfer-Encoding: chunked\r\n\r\n", "1\r\na\r\n"},
		{"second request drip", "GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: ", "a"},
	}
	ping := h2StallFrame(H2FramePing, 0, 0, make([]byte, 8))
	h2 := []stallCase{
		{"silent", "", ""},
		{"header block open", h2StallOpening(0, "GET", "/"), ""},
		{"header block drip", h2StallOpening(0, "GET", "/"), h2StallFrame(H2FrameContinuation, 0, 1, []byte{0x82})},
		{"partial frame", h2StallOpening(H2FlagEndHeaders|H2FlagEndStream, "GET", "/") + "\x00\x00\x10\x01", ""},
		{"body silence", h2StallOpening(H2FlagEndHeaders, "POST", "/"), ""},
		{"body silence pings", h2StallOpening(H2FlagEndHeaders, "POST", "/"), ping},
		{"body drip", h2StallOpening(H2FlagEndHeaders, "POST", "/"), h2StallFrame(H2FrameData, 0, 1, []byte("a"))},
		{"window shut", h2StallOpening(H2FlagEndHeaders|H2FlagEndStream, "GET", "/big"), ""},
		{"window shut pings", h2StallOpening(H2FlagEndHeaders|H2FlagEndStream, "GET", "/big"), ping},
		{"stream window shut", h2StallOpening(H2FlagEndHeaders|H2FlagEndStream, "GET", "/stream"), ""},
		{"stream window shut pings", h2StallOpening(H2FlagEndHeaders|H2FlagEndStream, "GET", "/stream"), ping},
	}
	run := func(label, addr string, version uint16, alpn string, cases []stallCase) {
		for _, tc := range cases {
			t.Run(label+"/"+strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
				t.Parallel()
				requireStallReleased(t, dialStall(t, addr, version, alpn), alpn == "h2", tc)
			})
		}
	}
	run("h1", plain, 0, "http/1.1", h1)
	run("tls12", secure, tls.VersionTLS12, "http/1.1", h1)
	run("tls13", secure, tls.VersionTLS13, "http/1.1", h1)
	run("h2c", plain, 0, "h2", h2)
	run("h2tls", secure, tls.VersionTLS13, "h2", h2)
}

func TestSteadyH2UploadsOutliveReadTimeout(t *testing.T) {
	for _, overTLS := range []bool{false, true} {
		addr := startStallServer(t, overTLS)
		version := uint16(0)
		if overTLS {
			version = tls.VersionTLS13
		}
		conn := dialStall(t, addr, version, "h2")
		released := make(chan error, 1)
		go func() {
			_, err := io.Copy(io.Discard, conn)
			released <- err
		}()
		_, _ = io.WriteString(conn, string(H2ClientPreface[:])+h2StallFrame(H2FrameSettings, 0, 0, nil))
		headers := h2FixRequestBlock("POST", "/")
		var carried []byte
		streamID := uint32(1)
		for end := turbo.Deadline(stallHealthyFor); turbo.Until(end) > 0; streamID += 2 {
			wire := append(carried, h2StallFrame(H2FrameHeaders, H2FlagEndHeaders, streamID, headers)...)
			wire = append(wire, h2StallFrame(H2FrameData, H2FlagEndStream, streamID, make([]byte, 100))...)
			cut := len(wire) - 20
			if _, err := conn.Write(wire[:cut]); err != nil {
				t.Fatalf("tls=%v: connection dropped mid-upload: %v", overTLS, err)
			}
			carried = append([]byte(nil), wire[cut:]...)
			turbo.Sleep(20 * time.Millisecond)
		}
		select {
		case err := <-released:
			t.Fatalf("tls=%v: steadily uploading connection was closed: %v", overTLS, err)
		default:
		}
	}
}

func TestH2OversizedBodyGetsStatus413(t *testing.T) {
	for _, overTLS := range []bool{false, true} {
		addr := startStallServer(t, overTLS)
		transport := &http.Transport{Protocols: new(http.Protocols), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		scheme := "http://"
		if overTLS {
			scheme = "https://"
			transport.Protocols.SetHTTP2(true)
		} else {
			transport.Protocols.SetUnencryptedHTTP2(true)
		}
		client := &http.Client{Transport: transport, Timeout: stallCeiling}
		resp, err := client.Post(scheme+addr+"/", "application/octet-stream", strings.NewReader(strings.Repeat("a", 2<<20)))
		if err != nil {
			t.Fatalf("tls=%v: %v", overTLS, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("tls=%v: status %d, want 413", overTLS, resp.StatusCode)
		}
		transport.CloseIdleConnections()
	}
}
