//go:build linux && amd64

package core

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	admissionBudget        = 1 << 20
	admissionUploadBytes   = 256 << 10
	admissionClients       = 24
	admissionRounds        = 3
	admissionShortWait     = 150 * time.Millisecond
	admissionPinnedBytes   = admissionBudget
	admissionSmallBody     = 64 << 10
	admissionSettleCeiling = 2 * time.Second
	admissionParkedBody    = 64 << 10
	admissionTinyWindow    = 1024
	admissionStressWorkers = 8
	admissionStressRounds  = 20000
	admissionStressMaxSize = admissionBudget / 4
)

func TestBodyAdmissionCounter(t *testing.T) {
	limited := &Server{config: Config{MaxInFlightBodyBytes: 100}}
	limited.limits.Store(&Limits{MaxBodySize: 80})
	unlimited := &Server{config: Config{MaxInFlightBodyBytes: -1}}
	unlimited.limits.Store(&Limits{MaxBodySize: 80})

	if got := limited.bodyAdmissionSize(50, 7); got != 50 {
		t.Fatalf("declared size: got %d want 50", got)
	}
	if got := limited.bodyAdmissionSize(-1, 7); got != 7 {
		t.Fatalf("undeclared size: got %d want 7", got)
	}
	if got := limited.bodyAdmissionSize(0, 0); got != 0 {
		t.Fatalf("empty body: got %d want 0", got)
	}
	if got := limited.bodyAdmissionSize(81, 7); got != 7 {
		t.Fatalf("oversized declaration: got %d want 7", got)
	}

	if !limited.admitBody(0, false) || limited.admittedBodyBytes.Load() != 0 {
		t.Fatal("zero bytes must be admitted without accounting")
	}
	if !limited.admitBody(60, false) || !limited.admitBody(40, false) {
		t.Fatal("bodies that fit must be admitted")
	}
	if limited.admitBody(1, false) {
		t.Fatal("a body beyond the budget must wait")
	}
	if limited.bodyAdmissionFits(1) {
		t.Fatal("a full budget must not report room")
	}
	if !limited.admitBody(1, true) || limited.admittedBodyBytes.Load() != 101 {
		t.Fatalf("forced admission must always succeed, counter %d", limited.admittedBodyBytes.Load())
	}
	limited.releaseAdmittedBody(101)
	if limited.admittedBodyBytes.Load() != 0 {
		t.Fatalf("counter after release: %d", limited.admittedBodyBytes.Load())
	}
	if !limited.bodyAdmissionFits(1000) || !limited.admitBody(1000, false) {
		t.Fatal("an idle server must admit a body larger than the whole budget")
	}
	limited.releaseAdmittedBody(1000)

	if !unlimited.admitBody(1<<40, false) || !unlimited.bodyAdmissionFits(1<<40) {
		t.Fatal("an unlimited budget must admit everything")
	}
	unlimited.releaseAdmittedBody(1 << 40)
	if unlimited.admittedBodyBytes.Load() != 0 {
		t.Fatal("an unlimited budget must not account")
	}
}

func TestBodyAdmissionCounterNeverOvershoots(t *testing.T) {
	srv := &Server{config: Config{MaxInFlightBodyBytes: admissionBudget}}
	var wg sync.WaitGroup
	overshoot := make(chan int64, admissionStressWorkers)
	for worker := 0; worker < admissionStressWorkers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := 0; round < admissionStressRounds; round++ {
				n := int64(1 + turbo.Intn(admissionStressMaxSize))
				if !srv.admitBody(n, false) {
					continue
				}
				if used := srv.admittedBodyBytes.Load(); used > admissionBudget {
					overshoot <- used
					srv.releaseAdmittedBody(n)
					return
				}
				srv.releaseAdmittedBody(n)
			}
		}()
	}
	wg.Wait()
	close(overshoot)
	for used := range overshoot {
		t.Errorf("admitted %d bytes with a budget of %d", used, admissionBudget)
	}
	if used := srv.admittedBodyBytes.Load(); used != 0 {
		t.Fatalf("counter did not return to zero: %d", used)
	}
}

func admissionAwaitIdle(t *testing.T, srv *Server) {
	t.Helper()
	start := turbo.Now()
	for turbo.Since(start) < admissionSettleCeiling {
		if srv.admittedBodyBytes.Load() == 0 && srv.inFlightBodyBytes.Load() == 0 {
			return
		}
		time.Sleep(harnessPollInterval)
	}
	t.Fatalf("budget not released: admitted %d reserved %d", srv.admittedBodyBytes.Load(), srv.inFlightBodyBytes.Load())
}

func TestBodyAdmissionWaitsInsteadOfFailing(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	for _, proto := range readScratchProtos {
		for _, listeners := range []int{1, 2} {
			t.Run(proto.name+"/listeners="+strconv.Itoa(listeners), func(t *testing.T) {
				ts := startReadScratchServer(t, proto.tls, func(c *Config) {
					c.MaxInFlightBodyBytes = admissionBudget
					c.Listeners = listeners
				})
				errs := make(chan error, admissionClients)
				var wg sync.WaitGroup
				for client := 0; client < admissionClients; client++ {
					cl := readScratchClient(t, ts, proto)
					wg.Add(1)
					go func(client int) {
						defer wg.Done()
						for round := 0; round < admissionRounds; round++ {
							if err := readScratchExchange(cl, ts, proto, seed, client*admissionRounds+round, admissionUploadBytes); err != nil {
								errs <- fmt.Errorf("client %d round %d: %w", client, round, err)
								return
							}
						}
					}(client)
				}
				wg.Wait()
				close(errs)
				for err := range errs {
					t.Error(err)
				}
				admissionAwaitIdle(t, ts.srv)
			})
		}
	}
}

func admissionPinBudget(t *testing.T, ts *testServer) *h2RawConn {
	t.Helper()
	rc := readScratchRawH2(t, ts)
	rc.write(H2FrameHeaders, H2FlagEndHeaders, 1, readScratchPostBlock(ts, "/digest", admissionPinnedBytes))
	rc.write(H2FrameData, 0, 1, []byte{0})
	start := turbo.Now()
	for turbo.Since(start) < admissionSettleCeiling {
		if ts.srv.admittedBodyBytes.Load() >= admissionPinnedBytes {
			return rc
		}
		time.Sleep(harnessPollInterval)
	}
	t.Fatalf("budget not pinned: admitted %d", ts.srv.admittedBodyBytes.Load())
	return nil
}

func TestBodyAdmissionForcedAfterMaxWait(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	for _, proto := range readScratchProtos {
		t.Run(proto.name, func(t *testing.T) {
			ts := newTestServer(t, testServerOptions{
				TLS:    proto.tls,
				Config: func(c *Config) { c.MaxInFlightBodyBytes = admissionBudget },
				Setup:  func(s *Server) { s.bodyAdmissionWait = int64(admissionShortWait) },
				Routes: readScratchRoutes,
			})
			holder := admissionPinBudgetOn(t, ts, proto)
			cl := readScratchClient(t, ts, proto)
			start := turbo.Now()
			if err := readScratchExchange(cl, ts, proto, seed, 0, admissionSmallBody); err != nil {
				t.Fatalf("upload behind a pinned budget: %v", err)
			}
			if waited := turbo.Since(start); waited < admissionShortWait/2 {
				t.Fatalf("upload finished after %v, expected it to wait for the budget first", waited)
			}
			_ = holder.Close()
			admissionAwaitIdle(t, ts.srv)
		})
	}
}

func admissionPinBudgetOn(t *testing.T, ts *testServer, proto readScratchProto) net.Conn {
	t.Helper()
	if proto.h2 {
		return admissionPinBudget(t, ts).conn
	}
	conn := ts.dial(t)
	head := "POST /digest HTTP/1.1\r\nHost: " + ts.domain + "\r\nContent-Length: " + strconv.Itoa(admissionPinnedBytes) + "\r\n\r\n0"
	if _, err := conn.Write([]byte(head)); err != nil {
		t.Fatalf("write pinning request: %v", err)
	}
	start := turbo.Now()
	for turbo.Since(start) < admissionSettleCeiling {
		if ts.srv.admittedBodyBytes.Load() >= admissionPinnedBytes {
			return conn
		}
		time.Sleep(harnessPollInterval)
	}
	t.Fatalf("budget not pinned: admitted %d", ts.srv.admittedBodyBytes.Load())
	return nil
}

func TestBodyAdmissionClosedWhileWaiting(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	for _, proto := range readScratchProtos {
		t.Run(proto.name, func(t *testing.T) {
			ts := startReadScratchServer(t, proto.tls, func(c *Config) { c.MaxInFlightBodyBytes = admissionBudget })
			holder := admissionPinBudgetOn(t, ts, proto)
			waiter := admissionWaitingUpload(t, ts, proto, readScratchPayload(seed, 1, admissionSmallBody))
			_ = waiter.Close()
			_ = holder.Close()
			admissionAwaitIdle(t, ts.srv)
			cl := readScratchClient(t, ts, proto)
			if err := readScratchExchange(cl, ts, proto, seed, 2, admissionSmallBody); err != nil {
				t.Fatalf("upload after the waiting connection closed: %v", err)
			}
			admissionAwaitIdle(t, ts.srv)
		})
	}
}

func admissionWaitingUpload(t *testing.T, ts *testServer, proto readScratchProto, payload []byte) net.Conn {
	t.Helper()
	if proto.h2 {
		rc := readScratchRawH2(t, ts)
		rc.write(H2FrameHeaders, H2FlagEndHeaders, 1, readScratchPostBlock(ts, "/digest", len(payload)))
		rc.write(H2FrameData, H2FlagEndStream, 1, payload)
		return rc.conn
	}
	conn := ts.dial(t)
	head := "POST /digest HTTP/1.1\r\nHost: " + ts.domain + "\r\nContent-Length: " + strconv.Itoa(len(payload)) + "\r\n\r\n"
	if _, err := conn.Write(append([]byte(head), payload...)); err != nil {
		t.Fatalf("write waiting request: %v", err)
	}
	return conn
}

func TestBodyAdmissionMultiplexedStreamsDoNotWait(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	for _, useTLS := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(useTLS), func(t *testing.T) {
			ts := startReadScratchServer(t, useTLS, func(c *Config) { c.MaxInFlightBodyBytes = admissionBudget })
			first := readScratchPayload(seed, 1, admissionBudget-admissionSmallBody)
			second := readScratchPayload(seed, 2, 2*admissionSmallBody)
			rc := readScratchRawH2(t, ts)
			rc.write(H2FrameHeaders, H2FlagEndHeaders, 1, readScratchPostBlock(ts, "/digest", len(first)))
			rc.write(H2FrameData, 0, 1, first[:1])
			rc.write(H2FrameHeaders, H2FlagEndHeaders, 3, readScratchPostBlock(ts, "/digest", len(second)))
			start := turbo.Now()
			for off := 0; off < len(second); off += H2DefaultMaxFrameSize {
				end := min(off+H2DefaultMaxFrameSize, len(second))
				flags := byte(0)
				if end == len(second) {
					flags = H2FlagEndStream
				}
				rc.write(H2FrameData, flags, 3, second[off:end])
			}
			status, body := rc.readScratchResponse(3)
			if status != "200" || string(body) != readScratchDigest(second) {
				t.Fatalf("second stream: status %q body %q", status, body)
			}
			if waited := turbo.Since(start); waited >= time.Duration(bodyAdmissionDefaultWaitNs)/2 {
				t.Fatalf("second stream waited %v behind its own connection", waited)
			}
			for off := 1; off < len(first); off += H2DefaultMaxFrameSize {
				end := min(off+H2DefaultMaxFrameSize, len(first))
				flags := byte(0)
				if end == len(first) {
					flags = H2FlagEndStream
				}
				rc.write(H2FrameData, flags, 1, first[off:end])
			}
			status, body = rc.readScratchResponse(1)
			if status != "200" || string(body) != readScratchDigest(first) {
				t.Fatalf("first stream: status %q body %q", status, body)
			}
			admissionAwaitIdle(t, ts.srv)
		})
	}
}

func TestBodyAdmissionParkedResponseEndsWait(t *testing.T) {
	seed := turbo.Uint64()
	t.Logf("seed %d", seed)
	big := readScratchPayload(seed, 9, admissionParkedBody)
	gate := make(chan struct{})
	ts := newTestServer(t, testServerOptions{
		Config: func(c *Config) { c.MaxInFlightBodyBytes = admissionBudget },
		Routes: func(r *Router) {
			r.POST("/digest", func(req *Request, resp *Response) {
				resp.Status(200).String(readScratchDigest(req.Body))
			})
			r.GET("/gated", func(req *Request, resp *Response) {
				<-gate
				resp.Status(200).Bytes(big)
			})
		},
	})
	holder := admissionPinBudget(t, ts)
	rc := h2RawDial(t, ts.addr, h2FixSettings([2]uint32{uint32(H2SettingInitialWindowSize), admissionTinyWindow}))
	rc.write(H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, 1, hpackBlock(
		[2]string{":method", "GET"},
		[2]string{":scheme", "http"},
		[2]string{":path", "/gated"},
		[2]string{":authority", ts.domain},
	))
	payload := readScratchPayload(seed, 3, admissionSmallBody)
	rc.write(H2FrameHeaders, H2FlagEndHeaders, 3, readScratchPostBlock(ts, "/digest", len(payload)))
	for off := 0; off < len(payload); off += H2DefaultMaxFrameSize {
		end := min(off+H2DefaultMaxFrameSize, len(payload))
		flags := byte(0)
		if end == len(payload) {
			flags = H2FlagEndStream
		}
		rc.write(H2FrameData, flags, 3, payload[off:end])
	}
	time.Sleep(admissionShortWait)
	start := turbo.Now()
	close(gate)
	var parked bytes.Buffer
	status3 := ""
	var body3 []byte
	for status3 == "" || len(body3) == 0 {
		f := rc.read()
		switch {
		case f.typ == H2FrameGoAway:
			t.Fatal("GOAWAY while waiting for the upload response")
		case f.typ == H2FrameRSTStream:
			t.Fatalf("stream %d reset", f.streamID)
		case f.typ == H2FrameData && f.streamID == 1:
			parked.Write(f.payload)
		case f.typ == H2FrameHeaders && f.streamID == 3:
			for _, field := range f.fields {
				if field[0] == ":status" {
					status3 = field[1]
				}
			}
		case f.typ == H2FrameData && f.streamID == 3:
			body3 = append(body3, f.payload...)
		}
	}
	if status3 != "200" || string(body3) != readScratchDigest(payload) {
		t.Fatalf("upload: status %q body %q", status3, body3)
	}
	if waited := turbo.Since(start); waited >= time.Duration(bodyAdmissionDefaultWaitNs)/2 {
		t.Fatalf("upload waited %v although its connection had a response parked on flow control", waited)
	}
	rc.write(H2FrameWindowUpdate, 0, 0, h2FixWindowIncrement(uint32(len(big))))
	rc.write(H2FrameWindowUpdate, 0, 1, h2FixWindowIncrement(uint32(len(big))))
	for parked.Len() < len(big) {
		f := rc.read()
		if f.typ == H2FrameData && f.streamID == 1 {
			parked.Write(f.payload)
		}
	}
	if !bytes.Equal(parked.Bytes(), big) {
		t.Fatal("parked response body differs")
	}
	_ = holder.conn.Close()
	admissionAwaitIdle(t, ts.srv)
}

func TestH2StreamResetDropsRequestBody(t *testing.T) {
	srv := &Server{config: Config{MaxInFlightBodyBytes: admissionBudget}}
	if !srv.admitBody(admissionSmallBody, false) {
		t.Fatal("admission on an idle server failed")
	}
	stream := &H2Stream{bodyOwner: srv, bodyAdmitted: admissionSmallBody}
	stream.Body = make([]byte, admissionSmallBody)
	stream.req.Body = stream.Body
	stream.Reset()
	if stream.req.Body != nil || stream.Body != nil {
		t.Fatal("a reset stream still references its request body")
	}
	stream.Body = make([]byte, h2BodyKeepCap)
	stream.Reset()
	if len(stream.Body) != 0 || cap(stream.Body) != h2BodyKeepCap {
		t.Fatalf("a small body buffer was not kept for reuse: len %d cap %d", len(stream.Body), cap(stream.Body))
	}
	if stream.bodyAdmitted != 0 || srv.admittedBodyBytes.Load() != 0 {
		t.Fatalf("admission not released: stream %d server %d", stream.bodyAdmitted, srv.admittedBodyBytes.Load())
	}
}

func TestH2BodyBufClasses(t *testing.T) {
	for n := 0; n <= 2*h2BodyBufMaxCap; n += 1 + n/7 {
		buf := acquireH2BodyBuf(n)
		if n > h2BodyBufMaxCap {
			if buf != nil {
				t.Fatalf("size %d: got a %d-byte pooled buffer above the largest class", n, cap(buf))
			}
			continue
		}
		if len(buf) != 0 || cap(buf) < n || cap(buf) < 1<<h2BodyBufMinShift {
			t.Fatalf("size %d: len %d cap %d", n, len(buf), cap(buf))
		}
		if cap(buf) > 1<<h2BodyBufMinShift && cap(buf)/2 >= n {
			t.Fatalf("size %d: class %d is larger than needed", n, cap(buf))
		}
		releaseH2BodyBuf(buf)
	}
	odd := make([]byte, 0, h2BodyBufMaxCap-1)
	releaseH2BodyBuf(odd)
	releaseH2BodyBuf(nil)
	var stream H2Stream
	stream.reserveBody(h2BodyKeepCap)
	if stream.Body != nil {
		t.Fatalf("a small body reserved a %d-byte buffer up front", cap(stream.Body))
	}
	stream.reserveBody(h2BodyKeepCap + 1)
	if len(stream.Body) != 0 || cap(stream.Body) != 1<<h2BodyBufMinShift {
		t.Fatalf("first class: len %d cap %d", len(stream.Body), cap(stream.Body))
	}
	held := stream.Body
	stream.reserveBody(int64(cap(held)))
	if cap(stream.Body) != cap(held) {
		t.Fatal("a buffer that already fits was replaced")
	}
	stream.reserveBody(h2BodyBufMaxCap + 1)
	if len(stream.Body) != 0 || cap(stream.Body) != h2BodyBufMaxCap+1 {
		t.Fatalf("large body buffer: len %d cap %d", len(stream.Body), cap(stream.Body))
	}
}

func TestH2BodyBufNotSharedWhileInUse(t *testing.T) {
	first := acquireH2BodyBuf(admissionTinyWindow)
	first = append(first, bytes.Repeat([]byte{0xAA}, admissionTinyWindow)...)
	second := acquireH2BodyBuf(admissionTinyWindow)
	second = append(second, bytes.Repeat([]byte{0x55}, admissionTinyWindow)...)
	for i, c := range first {
		if c != 0xAA {
			t.Fatalf("byte %d of a held buffer was overwritten", i)
		}
	}
	releaseH2BodyBuf(first)
	releaseH2BodyBuf(second)
}
