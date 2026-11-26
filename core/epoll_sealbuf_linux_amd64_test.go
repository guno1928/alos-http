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
	"testing"

	"github.com/guno1928/turbo"
)

var sealBufBoundarySizes = []int{0, 1, 100, 16000, 16382, 16383, 16384, 16385, 32766, 32767, 49149, 49150, 65535, 65536, 65537, 100000, 131072, 1 << 20}

const (
	sealBufSmallPendingLen = 700
	sealBufClassPendingLen = 60000
	sealBufPartsHeadLen    = 300
	sealBufFrameHeadLen    = h2FrameHeaderLen
	sealBufRandomRounds    = 200
	sealBufRandomMaxSize   = 200000
	sealBufRandomMaxPrefix = 70000
	sealBufStalledPeek     = 1000
	sealBufStalledRcvBuf   = 4096
	sealBufNeighbourRounds = 12
	sealBufE2ERepeats      = 2
)

type sealBufPrefix struct {
	name string
	make func() []byte
}

func sealBufPattern(size, salt int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i*31 + salt)
	}
	return b
}

func sealBufPrefixes() []sealBufPrefix {
	return []sealBufPrefix{
		{"nil", func() []byte { return nil }},
		{"small-empty", func() []byte { return make([]byte, 0, epollIOBufCap) }},
		{"small-pending", func() []byte {
			return append(make([]byte, 0, epollWorkerWriteBufMaxCap), sealBufPattern(sealBufSmallPendingLen, 1)...)
		}},
		{"class-pending", func() []byte {
			return append(make([]byte, 0, tlsSealBufSmallCap), sealBufPattern(sealBufClassPendingLen, 2)...)
		}},
	}
}

func sealBufConn(t *testing.T, suite directSealSuite) *epollConn {
	c := &epollConn{tls: true, worker: &epollWorker{}}
	suite.setup(t, c)
	return c
}

func sealBufCheck(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: sealed %d bytes, reference %d", what, len(got), len(want))
	}
}

func TestSealBufSealersMatchFrozenBuilders(t *testing.T) {
	for _, suite := range directSealSuites(t) {
		for _, size := range sealBufBoundarySizes {
			payload := sealBufPattern(size, size)
			for _, prefix := range sealBufPrefixes() {
				what := suite.name + "/" + prefix.name + "/" + strconv.Itoa(size)
				want := suite.want(t, prefix.make(), payload)

				sealBufCheck(t, what+"/whole", sealBufConn(t, suite).sealTLSAppData(prefix.make(), payload), want)

				h := min(size, sealBufPartsHeadLen)
				sealBufCheck(t, what+"/parts", sealBufConn(t, suite).sealTLSAppDataParts(prefix.make(), payload[:h], payload[h:]), want)

				owned := sealBufConn(t, suite)
				owned.resp.Status(200).Bytes(payload[h:])
				sealBufCheck(t, what+"/owned-body", owned.sealTLSResponseBody(prefix.make(), payload[:h], owned.resp.bodyBytesUnsafe()), want)

				n := min(size, h2SealedDataMax)
				frame := make([]byte, sealBufFrameHeadLen+n+1)
				copy(frame[sealBufFrameHeadLen:], payload[:n])
				head := sealBufPattern(sealBufFrameHeadLen, 3)
				saved := append([]byte(nil), frame...)
				frameWant := suite.want(t, prefix.make(), append(append([]byte(nil), head...), payload[:n]...))
				got := sealBufConn(t, suite).sealTLSFrameAroundBody(prefix.make(), head, frame, sealBufFrameHeadLen, n, true)
				sealBufCheck(t, what+"/frame-around", got, frameWant)
				if !bytes.Equal(frame, saved) {
					t.Fatalf("%s/frame-around: body bytes were not restored", what)
				}
			}
		}
	}
}

func TestSealBufSealersRandomMatchFrozenBuilders(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	turbo.Seed(seed)
	suites := directSealSuites(t)
	caps := []int{0, epollWorkerWriteBufMaxCap, tlsSealBufSmallCap, tlsSealBufLargeCap}
	for round := 0; round < sealBufRandomRounds; round++ {
		suite := suites[turbo.Intn(len(suites))]
		size := turbo.Intn(sealBufRandomMaxSize)
		pending := turbo.Intn(sealBufRandomMaxPrefix)
		prefixCap := max(pending, caps[turbo.Intn(len(caps))])
		prefixBytes := sealBufPattern(pending, round)
		newPrefix := func() []byte { return append(make([]byte, 0, prefixCap), prefixBytes...) }
		payload := sealBufPattern(size, round)
		split := turbo.Intn(size + 1)
		what := suite.name + "/round " + strconv.Itoa(round) + "/size " + strconv.Itoa(size) + "/pending " + strconv.Itoa(pending)
		want := suite.want(t, newPrefix(), payload)
		sealBufCheck(t, what+"/whole", sealBufConn(t, suite).sealTLSAppData(newPrefix(), payload), want)
		sealBufCheck(t, what+"/parts", sealBufConn(t, suite).sealTLSAppDataParts(newPrefix(), payload[:split], payload[split:]), want)
	}
}

func TestSealBufWorkerReusesClassBuffers(t *testing.T) {
	suite := directSealSuites(t)[1]
	c := sealBufConn(t, suite)
	w := c.worker
	payload := sealBufPattern(64<<10-sealBufPartsHeadLen, 4)

	first := c.sealTLSAppData(make([]byte, 0, epollIOBufCap), payload)
	if cap(first) != tlsSealBufSmallCap {
		t.Fatalf("64 KiB seal used cap %d, want the %d class", cap(first), tlsSealBufSmallCap)
	}
	w.releaseWriteBuf(first)
	if got := len(w.sealBufs[0].bufs); got != 1 {
		t.Fatalf("small class stack holds %d buffers after release, want 1", got)
	}
	second := c.sealTLSAppData(make([]byte, 0, epollIOBufCap), payload)
	if &second[:1][0] != &first[:1][0] {
		t.Fatal("second seal did not reuse the released class buffer")
	}

	large := c.sealTLSAppData(second[:0], sealBufPattern(100000, 5))
	if cap(large) != tlsSealBufLargeCap {
		t.Fatalf("growth past the small class used cap %d, want %d", cap(large), tlsSealBufLargeCap)
	}
	if got := len(w.sealBufs[0].bufs); got != 1 {
		t.Fatalf("moving to the large class left %d small buffers, want 1", got)
	}

	small := c.sealTLSAppData(make([]byte, 0, epollIOBufCap), sealBufPattern(100, 6))
	if cap(small) != epollIOBufCap {
		t.Fatalf("a small seal took a %d byte buffer", cap(small))
	}

	for i := 0; i < tlsSealBufSmallKeep; i++ {
		w.releaseSealBuf(make([]byte, 0, tlsSealBufSmallCap))
	}
	if w.releaseSealBuf(make([]byte, 0, tlsSealBufSmallCap)) {
		t.Fatalf("small class stack accepted more than %d buffers", tlsSealBufSmallKeep)
	}
	if w.releaseSealBuf(make([]byte, 0, tlsSealBufSmallCap+1)) {
		t.Fatal("a buffer outside every class was kept")
	}
}

func sealBufBodies() map[string][]byte {
	bodies := map[string][]byte{}
	for _, size := range sealBufBoundarySizes {
		bodies["/"+strconv.Itoa(size)] = sealBufPattern(size, size>>3)
	}
	return bodies
}

func sealBufRoutes(bodies map[string][]byte) func(*Router) {
	return func(r *Router) {
		for path, body := range bodies {
			r.GET("/nc"+path, func(req *Request, resp *Response) { resp.Status(200).BytesNoCopy(body) })
			r.GET("/cp"+path, func(req *Request, resp *Response) { resp.Status(200).Bytes(body) })
		}
	}
}

func sealBufFetchAll(t *testing.T, name string, client *http.Client, ts *testServer, bodies map[string][]byte, version uint16) {
	t.Helper()
	for path, want := range bodies {
		for _, kind := range []string{"/nc", "/cp"} {
			for rep := 0; rep < sealBufE2ERepeats; rep++ {
				resp, err := client.Get(ts.url(kind + path))
				if err != nil {
					t.Fatalf("%s %s%s rep %d: %v", name, kind, path, rep, err)
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatalf("%s %s%s rep %d: read body: %v", name, kind, path, rep, err)
				}
				if version != 0 && (resp.TLS == nil || resp.TLS.Version != version) {
					t.Fatalf("%s %s%s rep %d: negotiated a different TLS version", name, kind, path, rep)
				}
				if resp.StatusCode != 200 || !bytes.Equal(got, want) {
					t.Fatalf("%s %s%s rep %d: status=%d len=%d want %d", name, kind, path, rep, resp.StatusCode, len(got), len(want))
				}
			}
		}
	}
}

func TestSealBufE2EBoundaryBodies(t *testing.T) {
	bodies := sealBufBodies()
	plain := newTestServer(t, testServerOptions{Routes: sealBufRoutes(bodies)})
	sealBufFetchAll(t, "plain-h1", plain.client(t, ""), plain, bodies, 0)

	ts := newTestServer(t, testServerOptions{TLS: true, Routes: sealBufRoutes(bodies)})
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		cfg := ts.tlsConfig("http/1.1")
		cfg.MinVersion, cfg.MaxVersion = version, version
		tr := &http.Transport{TLSClientConfig: cfg, MaxConnsPerHost: 1}
		sealBufFetchAll(t, "tls-h1-"+strconv.Itoa(int(version)), &http.Client{Transport: tr, Timeout: harnessIOTimeout}, ts, bodies, version)
		tr.CloseIdleConnections()
	}
	sealBufFetchAll(t, "tls-h2", ts.client(t, "h2"), ts, bodies, tls.VersionTLS13)
}

func TestSealBufStalledResponseSurvivesNeighbours(t *testing.T) {
	stalled := sealBufPattern(1<<20, 7)
	neighbours := [][]byte{sealBufPattern(64<<10, 8), sealBufPattern(1<<20, 9), sealBufPattern(16<<10+1, 10)}
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: func(r *Router) {
		r.GET("/stalled", func(req *Request, resp *Response) { resp.Status(200).BytesNoCopy(stalled) })
		for i, body := range neighbours {
			r.GET("/n"+strconv.Itoa(i), func(req *Request, resp *Response) { resp.Status(200).BytesNoCopy(body) })
		}
	}})
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		cfg := ts.tlsConfig("http/1.1")
		cfg.MinVersion, cfg.MaxVersion = version, version

		raw, err := net.DialTimeout("tcp4", ts.addr, harnessIOTimeout)
		if err != nil {
			t.Fatal(err)
		}
		if err := raw.(*net.TCPConn).SetReadBuffer(sealBufStalledRcvBuf); err != nil {
			t.Fatal(err)
		}
		conn := tls.Client(raw, cfg)
		_ = conn.SetDeadline(wallDeadline(harnessIOTimeout))
		if _, err := io.WriteString(conn, "GET /stalled HTTP/1.1\r\nHost: "+ts.domain+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		if _, err := br.Peek(sealBufStalledPeek); err != nil {
			t.Fatalf("tls %x: peek stalled response: %v", version, err)
		}

		tr := &http.Transport{TLSClientConfig: cfg, MaxConnsPerHost: 1}
		client := &http.Client{Transport: tr, Timeout: harnessIOTimeout}
		for round := 0; round < sealBufNeighbourRounds; round++ {
			i := round % len(neighbours)
			resp, err := client.Get(ts.url("/n" + strconv.Itoa(i)))
			if err != nil {
				t.Fatalf("tls %x neighbour %d: %v", version, round, err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || !bytes.Equal(got, neighbours[i]) {
				t.Fatalf("tls %x neighbour %d: len=%d err=%v", version, round, len(got), err)
			}
		}
		tr.CloseIdleConnections()

		_ = conn.SetDeadline(wallDeadline(harnessIOTimeout))
		resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatalf("tls %x: read stalled response: %v", version, err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		if err != nil || !bytes.Equal(got, stalled) {
			t.Fatalf("tls %x: stalled response len=%d err=%v, want %d intact bytes", version, len(got), err, len(stalled))
		}
	}
}
