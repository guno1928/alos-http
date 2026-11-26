//go:build linux && amd64

package core

import (
	"encoding/binary"
	"strconv"
	"sync"
	"testing"
)

const (
	readGateTestThreshold = 8
	readGateTestConns     = 12
	readGateTestStreams   = 64
	readGateTestRounds    = 20
	readGateTestFD        = 7
	readGateTestFakeConns = 5
)

func readGateFakeWorker(threshold int) *epollWorker {
	return &epollWorker{server: &Server{inlineReadGate: threshold}}
}

func readGateFakeConn(w *epollWorker, fd int) *epollConn {
	return &epollConn{fd: fd, worker: w, generation: uint32(fd), bodyPaused: true}
}

func readGateFillQueue(w *epollWorker, tasks int) {
	w.inlineQ = make([]inlineTask, tasks)
	w.inlineHead = 0
}

func TestReadGateDefaultThreshold(t *testing.T) {
	w := readGateFakeWorker(0)
	readGateFillQueue(w, inlineReadGateDefault-1)
	if w.inlineBacklogged() {
		t.Fatal("gate closed below the default threshold")
	}
	readGateFillQueue(w, inlineReadGateDefault)
	if !w.inlineBacklogged() {
		t.Fatal("gate open at the default threshold")
	}
	w.inlineHead = 1
	if w.inlineBacklogged() {
		t.Fatal("gate counted tasks that already ran")
	}
}

func TestReadGateDefersThenResumesInOrder(t *testing.T) {
	w := readGateFakeWorker(readGateTestThreshold)
	readGateFillQueue(w, readGateTestThreshold)
	conns := make([]*epollConn, readGateTestFakeConns)
	for i := range conns {
		conns[i] = readGateFakeConn(w, readGateTestFD+i)
		w.readable(conns[i], false)
		w.readable(conns[i], false)
		if !conns[i].readDeferred || conns[i].readPending {
			t.Fatalf("conn %d was read while the queue was full", i)
		}
	}
	if len(w.deferredReads) != len(conns) {
		t.Fatalf("%d deferred entries for %d conns", len(w.deferredReads), len(conns))
	}
	w.resumeDeferredReads()
	if len(w.deferredReads) != len(conns) {
		t.Fatal("reads resumed while the queue was still full")
	}
	stale := conns[1]
	stale.generation++
	closed := conns[3]
	closed.fd = -1
	w.inlineHead = len(w.inlineQ)
	w.resumeDeferredReads()
	if len(w.deferredReads) != 0 {
		t.Fatalf("%d deferred entries left after the queue drained", len(w.deferredReads))
	}
	for i, c := range conns {
		resumed := c.readPending && !c.readDeferred
		wantResumed := c != stale && c != closed
		if resumed != wantResumed {
			t.Fatalf("conn %d resumed=%v want %v", i, resumed, wantResumed)
		}
	}
}

func TestReadGateKeepsHangUpForTheDeferredRead(t *testing.T) {
	w := readGateFakeWorker(readGateTestThreshold)
	readGateFillQueue(w, readGateTestThreshold)
	c := readGateFakeConn(w, readGateTestFD)
	w.readable(c, true)
	w.readable(c, false)
	if !c.deferredHup || c.peerHup {
		t.Fatalf("deferredHup=%v peerHup=%v after a deferred hang-up", c.deferredHup, c.peerHup)
	}
	w.inlineHead = len(w.inlineQ)
	w.resumeDeferredReads()
	if !c.peerHup || c.deferredHup || c.readDeferred || !c.readPending {
		t.Fatalf("peerHup=%v deferredHup=%v readDeferred=%v readPending=%v after the resumed read", c.peerHup, c.deferredHup, c.readDeferred, c.readPending)
	}
}

func readGateBurst(ts *testServer, conn, round int) []byte {
	scheme := "http"
	if ts.tls {
		scheme = "https"
	}
	var wire []byte
	for s := 0; s < readGateTestStreams; s++ {
		block := hpackBlock(
			[2]string{":method", "GET"},
			[2]string{":scheme", scheme},
			[2]string{":path", "/who?" + readGateQuery(conn, round, s)},
			[2]string{":authority", ts.domain},
		)
		var hdr [9]byte
		hdr[0], hdr[1], hdr[2] = byte(len(block)>>16), byte(len(block)>>8), byte(len(block))
		hdr[3] = H2FrameHeaders
		hdr[4] = H2FlagEndHeaders | H2FlagEndStream
		binary.BigEndian.PutUint32(hdr[5:], readGateStreamID(round, s))
		wire = append(append(wire, hdr[:]...), block...)
	}
	return wire
}

func readGateStreamID(round, s int) uint32 {
	return uint32(2*(round*readGateTestStreams+s) + 1)
}

func readGateQuery(conn, round, s int) string {
	return "c=" + strconv.Itoa(conn) + "&r=" + strconv.Itoa(round) + "&s=" + strconv.Itoa(s)
}

func (rc *h2RawConn) readGateCollect(conn, round int) string {
	bodies := make(map[uint32][]byte, readGateTestStreams)
	ended := 0
	for ended < readGateTestStreams {
		f, err := rc.tryRead()
		if err != nil {
			return "conn " + strconv.Itoa(conn) + ": " + err.Error()
		}
		switch f.typ {
		case H2FrameGoAway:
			return "conn " + strconv.Itoa(conn) + ": GOAWAY"
		case H2FrameRSTStream:
			return "conn " + strconv.Itoa(conn) + ": stream " + strconv.Itoa(int(f.streamID)) + " reset"
		case H2FrameData:
			bodies[f.streamID] = append(bodies[f.streamID], f.payload...)
		}
		if (f.typ == H2FrameHeaders || f.typ == H2FrameData) && f.flags&H2FlagEndStream != 0 {
			ended++
		}
	}
	for s := 0; s < readGateTestStreams; s++ {
		if got, want := string(bodies[readGateStreamID(round, s)]), readGateQuery(conn, round, s); got != want {
			return "conn " + strconv.Itoa(conn) + " stream " + strconv.Itoa(s) + ": body " + got + " want " + want
		}
	}
	return ""
}

func TestReadGateBurstsAreAnsweredInFull(t *testing.T) {
	for _, proto := range readScratchProtos {
		if !proto.h2 {
			continue
		}
		t.Run(proto.name, func(t *testing.T) {
			ts := newTestServer(t, testServerOptions{
				TLS:   proto.tls,
				Setup: func(s *Server) { s.inlineReadGate = readGateTestThreshold },
				Routes: func(r *Router) {
					r.GET("/who", func(req *Request, resp *Response) { resp.Status(200).String(req.Query) })
				},
			})
			conns := make([]*h2RawConn, readGateTestConns)
			for i := range conns {
				conns[i] = readScratchRawH2(t, ts)
			}
			before := inlineReadDeferrals.Load()
			for round := 0; round < readGateTestRounds; round++ {
				var wg sync.WaitGroup
				failures := make(chan string, len(conns))
				for i, rc := range conns {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if _, err := rc.conn.Write(readGateBurst(ts, i, round)); err != nil {
							failures <- "conn " + strconv.Itoa(i) + " write: " + err.Error()
							return
						}
						if failure := rc.readGateCollect(i, round); failure != "" {
							failures <- failure
						}
					}()
				}
				wg.Wait()
				close(failures)
				for failure := range failures {
					t.Fatalf("round %d: %s", round, failure)
				}
			}
			if deferred := inlineReadDeferrals.Load() - before; deferred == 0 {
				t.Fatalf("no read was deferred across %d rounds of %d simultaneous bursts", readGateTestRounds, readGateTestConns)
			}
		})
	}
}
