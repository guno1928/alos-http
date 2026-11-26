//go:build linux && amd64

package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	readScratchCeiling     = 10 * time.Second
	readScratchClients     = 6
	readScratchMirrorMax   = 70000
	readScratchMaxChunk    = 20000
	readScratchBigFrame    = 300 << 10
	readScratchFrameLimit  = 1 << 20
	readScratchSharedCap   = 64 << 10
	readScratchGateBody    = 3000
	readScratchGateRounds  = 20
	readScratchGateOthers  = 3
	readScratchPayloadMul  = 0x9E3779B97F4A7C15
	readScratchPayloadStep = 0xBF58476D1CE4E5B9
)

var readScratchSizes = []int{
	0, 1, 100, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 8191, 8192, 8193, 16383, 16384, 16385, 20000,
	32767, 32768, 32769, 65535, 65536, 65537, 100000, 262144, 1 << 20,
}

type readScratchProto struct {
	name string
	tls  bool
	h2   bool
}

var readScratchProtos = []readScratchProto{
	{name: "h1", tls: false, h2: false},
	{name: "h1-tls", tls: true, h2: false},
	{name: "h2c", tls: false, h2: true},
	{name: "h2-tls", tls: true, h2: true},
}

func readScratchPayload(seed uint64, client, size int) []byte {
	out := make([]byte, size)
	state := seed ^ uint64(client+1)*readScratchPayloadMul ^ uint64(size+1)*readScratchPayloadStep
	for i := range out {
		state = state*readScratchPayloadMul + readScratchPayloadStep
		out[i] = byte(state >> 56)
	}
	return out
}

func readScratchDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]) + ":" + strconv.Itoa(len(body))
}

func startReadScratchServer(t *testing.T, useTLS bool, tune func(*Config)) *testServer {
	t.Helper()
	return newTestServer(t, testServerOptions{TLS: useTLS, Config: tune, Routes: readScratchRoutes})
}

func readScratchRoutes(r *Router) {
	r.POST("/digest", func(req *Request, resp *Response) {
		resp.Status(200).String(readScratchDigest(req.Body))
	})
	r.POST("/mirror", func(req *Request, resp *Response) {
		resp.Status(200).Bytes(append([]byte(nil), req.Body...))
	})
}

type splitWriteConn struct {
	net.Conn
	maxChunk int
}

func (c *splitWriteConn) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n := 1 + turbo.Intn(c.maxChunk)
		if n > len(p)-written {
			n = len(p) - written
		}
		m, err := c.Conn.Write(p[written : written+n])
		written += m
		if err != nil {
			return written, err
		}
		runtime.Gosched()
	}
	return written, nil
}

func readScratchDial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	return &splitWriteConn{Conn: conn, maxChunk: readScratchMaxChunk}, nil
}

func readScratchClient(t *testing.T, ts *testServer, proto readScratchProto) *http.Client {
	t.Helper()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return readScratchDial(ctx, addr)
		},
	}
	protocols := new(http.Protocols)
	switch {
	case proto.tls && proto.h2:
		protocols.SetHTTP2(true)
		tr.TLSClientConfig = ts.tlsConfig("h2")
	case proto.tls:
		protocols.SetHTTP1(true)
		tr.TLSClientConfig = ts.tlsConfig("http/1.1")
	case proto.h2:
		protocols.SetUnencryptedHTTP2(true)
	default:
		protocols.SetHTTP1(true)
	}
	tr.Protocols = protocols
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: readScratchCeiling}
}

func readScratchPost(cl *http.Client, url string, body []byte, wantProtoMajor int) ([]byte, error) {
	resp, err := cl.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d body %q", resp.StatusCode, got)
	}
	if resp.ProtoMajor != wantProtoMajor {
		return nil, fmt.Errorf("served over HTTP/%d, want HTTP/%d", resp.ProtoMajor, wantProtoMajor)
	}
	return got, nil
}

func readScratchExchange(cl *http.Client, ts *testServer, proto readScratchProto, seed uint64, client, size int) error {
	wantMajor := 1
	if proto.h2 {
		wantMajor = 2
	}
	payload := readScratchPayload(seed, client, size)
	got, err := readScratchPost(cl, ts.url("/digest"), payload, wantMajor)
	if err != nil {
		return fmt.Errorf("digest size %d: %w", size, err)
	}
	if want := readScratchDigest(payload); string(got) != want {
		return fmt.Errorf("digest size %d: got %q want %q", size, got, want)
	}
	if size > readScratchMirrorMax {
		return nil
	}
	got, err = readScratchPost(cl, ts.url("/mirror"), payload, wantMajor)
	if err != nil {
		return fmt.Errorf("mirror size %d: %w", size, err)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("mirror size %d: body differs (got %d bytes)", size, len(got))
	}
	return nil
}

func TestReadScratchBodyIntegrity(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	for _, proto := range readScratchProtos {
		t.Run(proto.name, func(t *testing.T) {
			ts := startReadScratchServer(t, proto.tls, nil)
			errs := make(chan error, readScratchClients*len(readScratchSizes))
			var wg sync.WaitGroup
			for client := 0; client < readScratchClients; client++ {
				cl := readScratchClient(t, ts, proto)
				wg.Add(1)
				go func(client int) {
					defer wg.Done()
					if !proto.h2 {
						for _, size := range readScratchSizes {
							if err := readScratchExchange(cl, ts, proto, seed, client, size); err != nil {
								errs <- fmt.Errorf("client %d: %w", client, err)
								return
							}
						}
						return
					}
					var streams sync.WaitGroup
					for _, size := range readScratchSizes {
						streams.Add(1)
						go func(size int) {
							defer streams.Done()
							if err := readScratchExchange(cl, ts, proto, seed, client, size); err != nil {
								errs <- fmt.Errorf("client %d: %w", client, err)
							}
						}(size)
					}
					streams.Wait()
				}(client)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
		})
	}
}

func readScratchRawH2(t *testing.T, ts *testServer) *h2RawConn {
	t.Helper()
	if !ts.tls {
		return h2RawDial(t, ts.addr, nil)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: readScratchCeiling}, "tcp4", ts.addr, ts.tlsConfig("h2"))
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	rc, _ := h2HandshakeCaptureSettings(t, conn)
	return rc
}

func readScratchPostBlock(ts *testServer, path string, size int) []byte {
	scheme := "http"
	if ts.tls {
		scheme = "https"
	}
	return hpackBlock(
		[2]string{":method", "POST"},
		[2]string{":scheme", scheme},
		[2]string{":path", path},
		[2]string{":authority", ts.domain},
		[2]string{"content-length", strconv.Itoa(size)},
	)
}

func (rc *h2RawConn) readScratchResponse(streamID uint32) (string, []byte) {
	rc.t.Helper()
	status := ""
	var body []byte
	for {
		f := rc.read()
		if f.typ == H2FrameGoAway {
			rc.t.Fatalf("GOAWAY before stream %d completed", streamID)
		}
		if f.streamID != streamID {
			continue
		}
		switch f.typ {
		case H2FrameRSTStream:
			rc.t.Fatalf("stream %d reset", streamID)
		case H2FrameHeaders:
			if f.fieldErr != nil {
				rc.t.Fatalf("decode response headers: %v", f.fieldErr)
			}
			for _, field := range f.fields {
				if field[0] == ":status" {
					status = field[1]
				}
			}
		case H2FrameData:
			body = append(body, f.payload...)
		}
		if (f.typ == H2FrameHeaders || f.typ == H2FrameData) && f.flags&H2FlagEndStream != 0 {
			return status, body
		}
	}
}

func TestReadScratchOversizedFrameGrowsBuffer(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	for _, useTLS := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(useTLS), func(t *testing.T) {
			ts := startReadScratchServer(t, useTLS, func(c *Config) { c.H2MaxFrameSize = readScratchFrameLimit })
			rc := readScratchRawH2(t, ts)
			for round, size := range []int{readScratchBigFrame, 1, readScratchBigFrame + 1, readScratchSharedCap, readScratchSharedCap + 1} {
				streamID := uint32(2*round + 1)
				payload := readScratchPayload(seed, round, size)
				rc.write(H2FrameHeaders, H2FlagEndHeaders, streamID, readScratchPostBlock(ts, "/digest", size))
				rc.write(H2FrameData, H2FlagEndStream, streamID, payload)
				status, body := rc.readScratchResponse(streamID)
				if status != "200" {
					t.Fatalf("frame of %d bytes: status %q", size, status)
				}
				if want := readScratchDigest(payload); string(body) != want {
					t.Fatalf("frame of %d bytes: got %q want %q", size, body, want)
				}
			}
		})
	}
}

type gatedWriteConn struct {
	net.Conn
	armed   bool
	halfway chan struct{}
	release chan struct{}
}

func (c *gatedWriteConn) Write(p []byte) (int, error) {
	if !c.armed || len(p) < 2 {
		return c.Conn.Write(p)
	}
	c.armed = false
	half := len(p) / 2
	n, err := c.Conn.Write(p[:half])
	close(c.halfway)
	if err != nil {
		return n, err
	}
	<-c.release
	m, err := c.Conn.Write(p[half:])
	return n + m, err
}

func newGatedWriteConn(t *testing.T, addr string) *gatedWriteConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, readScratchCeiling)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(wallDeadline(readScratchCeiling))
	return &gatedWriteConn{Conn: conn, halfway: make(chan struct{}), release: make(chan struct{})}
}

func readScratchChurn(t *testing.T, ts *testServer, proto readScratchProto, seed uint64) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, readScratchGateOthers)
	for other := 0; other < readScratchGateOthers; other++ {
		cl := readScratchClient(t, ts, proto)
		wg.Add(1)
		go func(other int) {
			defer wg.Done()
			for round := 0; round < readScratchGateRounds; round++ {
				size := readScratchSizes[(other+round)%len(readScratchSizes)]
				if err := readScratchExchange(cl, ts, proto, seed, other+round, size); err != nil {
					errs <- err
					return
				}
			}
		}(other)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestReadScratchLeftoverSurvivesOtherConns(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	payload := readScratchPayload(seed, readScratchClients, readScratchGateBody)

	t.Run("h1-tls", func(t *testing.T) {
		ts := startReadScratchServer(t, true, nil)
		gated := newGatedWriteConn(t, ts.addr)
		conn := tls.Client(gated, ts.tlsConfig("http/1.1"))
		if err := conn.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		gated.armed = true
		done := make(chan error, 1)
		go func() {
			req := "POST /mirror HTTP/1.1\r\nHost: " + ts.domain + "\r\nContent-Length: " + strconv.Itoa(len(payload)) + "\r\n\r\n"
			_, err := conn.Write(append([]byte(req), payload...))
			done <- err
		}()
		<-gated.halfway
		readScratchChurn(t, ts, readScratchProto{name: "h1-tls", tls: true}, seed)
		close(gated.release)
		if err := <-done; err != nil {
			t.Fatalf("write: %v", err)
		}
		_, body := readH1Response(t, bufio.NewReader(conn), "POST")
		if !bytes.Equal(body, payload) {
			t.Fatalf("mirrored body differs (got %d bytes)", len(body))
		}
	})

	for _, useTLS := range []bool{false, true} {
		t.Run("h2 tls="+strconv.FormatBool(useTLS), func(t *testing.T) {
			ts := startReadScratchServer(t, useTLS, nil)
			gated := newGatedWriteConn(t, ts.addr)
			var conn net.Conn = gated
			if useTLS {
				tc := tls.Client(gated, ts.tlsConfig("h2"))
				if err := tc.Handshake(); err != nil {
					t.Fatalf("handshake: %v", err)
				}
				conn = tc
			}
			rc, _ := h2HandshakeCaptureSettings(t, conn)
			rc.write(H2FrameHeaders, H2FlagEndHeaders, 1, readScratchPostBlock(ts, "/mirror", len(payload)))
			gated.armed = true
			done := make(chan struct{})
			go func() {
				defer close(done)
				rc.write(H2FrameData, H2FlagEndStream, 1, payload)
			}()
			<-gated.halfway
			readScratchChurn(t, ts, readScratchProto{name: "h2", tls: useTLS, h2: true}, seed)
			close(gated.release)
			<-done
			status, body := rc.readScratchResponse(1)
			if status != "200" {
				t.Fatalf("status %q", status)
			}
			if !bytes.Equal(body, payload) {
				t.Fatalf("mirrored body differs (got %d bytes)", len(body))
			}
		})
	}
}
