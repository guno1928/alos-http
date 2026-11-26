//go:build linux && amd64

package core

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	heldPlainRequests      = 60
	heldPlainBigBody       = 20 << 10
	heldPlainBigEvery      = 7
	heldPlainRootEvery     = 5
	heldPlainRecordBytes   = tlsRecordHeaderLen + 1 + 16
	heldPlainMaxRecords    = heldPlainRequests / 2
	heldPlainRootBody      = "root-page"
	heldPlainLongQueryPad  = 600
	heldPlainOversizeCount = 2 * tlsHeldPlainMax / heldPlainLongQueryPad
)

type heldPlainCountingConn struct {
	net.Conn
	read atomic.Int64
}

func (c *heldPlainCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

type heldPlainCountingReader struct {
	src  io.Reader
	read int64
}

func (r *heldPlainCountingReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	r.read += int64(n)
	return n, err
}

func heldPlainRoutes(r *Router) {
	r.GET("/", func(req *Request, resp *Response) { resp.Status(200).String(heldPlainRootBody) })
	r.GET("/who", func(req *Request, resp *Response) { resp.Status(200).String(req.Query) })
	r.GET("/big", func(req *Request, resp *Response) {
		resp.Status(200).Bytes(bytes.Repeat([]byte(req.Query), heldPlainBigBody/len(req.Query)+1)[:heldPlainBigBody])
	})
}

type heldPlainClient struct {
	raw   *heldPlainCountingConn
	conn  *tls.Conn
	plain *heldPlainCountingReader
	br    *bufio.Reader
}

func heldPlainDial(t *testing.T, ts *testServer, maxVersion uint16) *heldPlainClient {
	t.Helper()
	tcp, err := net.DialTimeout("tcp4", ts.addr, readScratchCeiling)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	_ = tcp.SetDeadline(wallDeadline(readScratchCeiling))
	raw := &heldPlainCountingConn{Conn: tcp}
	cfg := ts.tlsConfig("http/1.1")
	cfg.MaxVersion = maxVersion
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	plain := &heldPlainCountingReader{src: conn}
	return &heldPlainClient{raw: raw, conn: conn, plain: plain, br: bufio.NewReader(plain)}
}

func heldPlainGet(ts *testServer, target string, closeAfter bool) string {
	req := "GET " + target + " HTTP/1.1\r\nHost: " + ts.domain + "\r\n"
	if closeAfter {
		req += "Connection: close\r\n"
	}
	return req + "\r\n"
}

func (cl *heldPlainClient) expect(t *testing.T, index int, want string) {
	t.Helper()
	resp, err := http.ReadResponse(cl.br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("response %d: %v", index, err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(got) != want {
		t.Fatalf("response %d: status %d err %v body %d bytes %.40q, want %d bytes %.40q", index, resp.StatusCode, err, len(got), got, len(want), want)
	}
}

func heldPlainMixedTarget(i int) (target, want string) {
	query := "i=" + strconv.Itoa(i)
	switch {
	case i%heldPlainBigEvery == heldPlainBigEvery-1:
		return "/big?" + query, strings.Repeat(query, heldPlainBigBody/len(query)+1)[:heldPlainBigBody]
	case i%heldPlainRootEvery == heldPlainRootEvery-1:
		return "/", heldPlainRootBody
	}
	return "/who?" + query, query
}

func heldPlainVersions() map[string]uint16 {
	return map[string]uint16{"tls13": tls.VersionTLS13, "tls12": tls.VersionTLS12}
}

func TestTLSHeldPlainKeepsPipelinedResponsesInOrder(t *testing.T) {
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: heldPlainRoutes})
	for name, version := range heldPlainVersions() {
		t.Run(name, func(t *testing.T) {
			cl := heldPlainDial(t, ts, version)
			var wire strings.Builder
			wants := make([]string, heldPlainRequests)
			for i := range wants {
				target, want := heldPlainMixedTarget(i)
				wants[i] = want
				wire.WriteString(heldPlainGet(ts, target, i == heldPlainRequests-1))
			}
			writeErr := make(chan error, 1)
			go func() {
				_, err := io.WriteString(cl.conn, wire.String())
				writeErr <- err
			}()
			for i, want := range wants {
				cl.expect(t, i, want)
			}
			if err := <-writeErr; err != nil {
				t.Fatalf("write pipeline: %v", err)
			}
			if _, err := cl.br.ReadByte(); err != io.EOF {
				t.Fatalf("connection stayed open after Connection: close: %v", err)
			}
		})
	}
}

func TestTLSHeldPlainCoalescesPipelinedResponses(t *testing.T) {
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: heldPlainRoutes})
	for name, version := range heldPlainVersions() {
		t.Run(name, func(t *testing.T) {
			cl := heldPlainDial(t, ts, version)
			if _, err := io.WriteString(cl.conn, heldPlainGet(ts, "/who?warm=1", false)); err != nil {
				t.Fatalf("write warm-up: %v", err)
			}
			cl.expect(t, -1, "warm=1")
			cipherBefore, plainBefore := cl.raw.read.Load(), cl.plain.read
			var wire strings.Builder
			for i := 0; i < heldPlainRequests; i++ {
				wire.WriteString(heldPlainGet(ts, "/who?i="+strconv.Itoa(i), false))
			}
			if _, err := io.WriteString(cl.conn, wire.String()); err != nil {
				t.Fatalf("write pipeline: %v", err)
			}
			for i := 0; i < heldPlainRequests; i++ {
				cl.expect(t, i, "i="+strconv.Itoa(i))
			}
			overhead := (cl.raw.read.Load() - cipherBefore) - (cl.plain.read - plainBefore)
			if limit := int64(heldPlainMaxRecords * heldPlainRecordBytes); overhead > limit {
				t.Fatalf("%d pipelined responses carried %d bytes of record framing, want at most %d (about %d records)", heldPlainRequests, overhead, limit, heldPlainMaxRecords)
			}
		})
	}
}

func TestTLSHeldPlainSealsWhenHeldBytesExceedTheLimit(t *testing.T) {
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: heldPlainRoutes})
	cl := heldPlainDial(t, ts, tls.VersionTLS13)
	pad := strings.Repeat("p", heldPlainLongQueryPad)
	var wire strings.Builder
	for i := 0; i < heldPlainOversizeCount; i++ {
		wire.WriteString(heldPlainGet(ts, "/who?i="+strconv.Itoa(i)+"&pad="+pad, false))
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := io.WriteString(cl.conn, wire.String())
		writeErr <- err
	}()
	for i := 0; i < heldPlainOversizeCount; i++ {
		cl.expect(t, i, "i="+strconv.Itoa(i)+"&pad="+pad)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write pipeline: %v", err)
	}
}

func TestTLSHeldPlainSingleRequestIsNotDelayed(t *testing.T) {
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: heldPlainRoutes})
	cl := heldPlainDial(t, ts, tls.VersionTLS13)
	for i := 0; i < heldPlainRootEvery; i++ {
		query := "solo=" + strconv.Itoa(i)
		if _, err := io.WriteString(cl.conn, heldPlainGet(ts, "/who?"+query, false)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		cl.expect(t, i, query)
	}
}
