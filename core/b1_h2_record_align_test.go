//go:build linux && amd64

package core

import (
	"bytes"
	"strconv"
	"sync"
	"testing"

	"github.com/guno1928/turbo"
)

const (
	b1StreamID             uint32 = 1
	b1PrefixStreamID       uint32 = 3
	b1NoBatch                     = -1
	b1LargeWindow                 = 1 << 30
	b1MaxPasses                   = 1 << 16
	b1RandomCases                 = 160
	b1RandomMaxBody               = 300 << 10
	b1RandomMaxPrefix             = 3 * MaxRecordPayload
	b1RandomMinWindow             = 512
	b1RandomMaxWindow             = 200 << 10
	b1FuzzMaxBody                 = 2 << 20
	b1ExpectedRecordsSaved        = 1

	b1FuzzFlagTLS12    uint8 = 1
	b1FuzzFlagBorrowed uint8 = 2
	b1FuzzFlagBatch    uint8 = 4
)

type b1Case struct {
	size     int
	tls12    bool
	borrowed bool
	prefix   int
	window   int64
	credit   int64
}

func (cs b1Case) name() string {
	tls := "tls13"
	if cs.tls12 {
		tls = "tls12"
	}
	body := "owned"
	if cs.borrowed {
		body = "borrowed"
	}
	return strconv.Itoa(cs.size) + "/" + tls + "/" + body + "/prefix" + strconv.Itoa(cs.prefix) + "/win" + strconv.FormatInt(cs.window, 10) + "/credit" + strconv.FormatInt(cs.credit, 10)
}

type b1Frame struct {
	typ      byte
	flags    byte
	streamID uint32
	payload  []byte
}

type b1Result struct {
	records      int
	frames       []b1Frame
	headers      [][2]string
	streamWindow int64
	connWindow   int64
	respOff      int
	passes       int
}

var b1Server = sync.OnceValue(func() *Server { return New(Config{HTTPAddr: "-", LogRequests: false}) })

type b1Emitter func(c *epollConn, w *epollWorker, stream *H2Stream, streamID uint32) bool

func b1SealWindowedReference(c *epollConn, w *epollWorker, stream *H2Stream, streamID uint32, budget int) bool {
	st := &c.h2
	body := stream.resp.transmittedBodyBytes()
	out := c.writeBuf
	head := w.h2FinishScratch[:0]
	if st.sealBatch {
		out, head = st.sealedOut, c.writeBuf
	}
	head = c.h2AppendResponseHead(head, stream, streamID, len(body))
	frameLimit := min(st.dataFrameLimit(), h2SealedDataMax)
	mutable := stream.resp.ownsBodyBuffer(body)
	for sent := 0; stream.respOff < len(body) && sent < budget; {
		n, flags := c.h2DataChunk(stream, len(body), frameLimit)
		if n <= 0 {
			break
		}
		head = appendH2FrameHeader(head, H2FrameData, flags, streamID, n)
		out = c.sealTLSFrameAroundBody(out, head, body, stream.respOff, n, mutable)
		sent += len(head) + n
		head = head[:0]
		c.h2ConsumeData(stream, n)
	}
	if st.sealBatch {
		st.sealedOut, c.writeBuf = out, head
		st.sealedBacklog = len(out) - c.writeSent
	} else {
		if len(head) > 0 {
			out = c.sealTLSAppData(out, head)
		}
		c.writeBuf, w.h2FinishScratch = out, head[:0]
	}
	return stream.respOff >= len(body)
}

func b1EmitReference(c *epollConn, w *epollWorker, stream *H2Stream, streamID uint32) bool {
	budget := h2StreamSocketHighMark - c.h2OutputBacklog()
	if c.h2SealsDirect(stream) {
		return b1SealWindowedReference(c, w, stream, streamID, budget)
	}
	if c.sealsH2Output() {
		plain, done := c.h2AppendWindowed(w.h2FinishScratch[:0], stream, streamID, budget)
		w.h2FinishScratch = plain[:0]
		if len(plain) > 0 {
			c.writeBuf = c.sealTLSAppData(c.writeBuf, plain)
		}
		return done
	}
	var done bool
	c.writeBuf, done = c.h2AppendWindowed(c.writeBuf, stream, streamID, budget)
	return done
}

func b1EmitCurrent(c *epollConn, w *epollWorker, stream *H2Stream, streamID uint32) bool {
	return c.h2EmitWindowed(w, stream, streamID)
}

func b1Body(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + i>>8 + 7)
	}
	return b
}

func b1PrefixFrame(n int) []byte {
	if n < h2FrameHeaderLen {
		return nil
	}
	return appendH2Frame(nil, H2FrameData, H2FlagEndStream, b1PrefixStreamID, bytes.Repeat([]byte{'p'}, n-h2FrameHeaderLen))
}

func b1Run(t *testing.T, cs b1Case, emit b1Emitter) b1Result {
	t.Helper()
	c := perfTLSSealConn(t, cs.tls12)
	w := c.worker
	w.server = b1Server()
	c.h2.init(H2HeaderTableSize, h2HeaderListLimitFor(H2MaxHeaderListSize))
	c.h2.connWindow = cs.window
	stream := StreamPool.Get().(*H2Stream)
	stream.Reset()
	stream.ID = b1StreamID
	stream.Window.Store(cs.window)
	stream.resp.Reset()
	stream.req.Method = "GET"
	stream.resp.lazyReq = &stream.req
	body := b1Body(cs.size)
	if cs.borrowed {
		stream.resp.Status(200).BytesNoCopy(body)
	} else {
		stream.resp.Status(200).Bytes(body)
	}
	var wire []byte
	res := b1Result{}
	for done := false; !done; {
		if res.passes++; res.passes > b1MaxPasses {
			t.Fatalf("%s: response not finished after %d passes", cs.name(), b1MaxPasses)
		}
		if res.passes == 1 && cs.prefix != b1NoBatch {
			c.beginH2SealBatch(w)
			c.writeBuf = append(c.writeBuf, b1PrefixFrame(cs.prefix)...)
			done = emit(c, w, stream, b1StreamID)
			c.endH2SealBatch(w)
		} else {
			done = emit(c, w, stream, b1StreamID)
		}
		wire = append(wire, c.writeBuf[c.writeSent:]...)
		c.writeBuf = c.writeBuf[:0]
		c.writeSent = 0
		if done {
			break
		}
		if stream.Window.Load() <= 0 {
			stream.Window.Add(cs.credit)
		}
		if c.h2.connWindow <= 0 {
			c.h2.connWindow += cs.credit
		}
	}
	res.streamWindow = stream.Window.Load()
	res.connWindow = c.h2.connWindow
	res.respOff = stream.respOff
	plain, records := b1Decrypt(t, cs, wire)
	res.records = records
	res.frames = b1ParseFrames(t, plain)
	res.headers = b1DecodeHeaders(t, res.frames)
	stream.Reset()
	StreamPool.Put(stream)
	if !bytes.Equal(body, b1Body(cs.size)) {
		t.Fatalf("%s: sealing modified the caller's body bytes", cs.name())
	}
	return res
}

func b1Decrypt(t *testing.T, cs b1Case, wire []byte) ([]byte, int) {
	t.Helper()
	records := d01SplitRecords(t, wire)
	var plain []byte
	if cs.tls12 {
		_, reader := newTestTLS12Pair(t)
		for i, rec := range records {
			typ, pt, ok := reader.open(bytes.Clone(rec))
			if !ok || typ != 0x17 {
				t.Fatalf("%s: TLS 1.2 record %d does not open (ok=%v type=%#x)", cs.name(), i, ok, typ)
			}
			plain = append(plain, pt...)
		}
		return plain, len(records)
	}
	reader := newTestTrafficAEAD(t)
	for i, rec := range records {
		pt, err := reader.Decrypt(bytes.Clone(rec[tlsRecordHeaderLen:]))
		if err != nil {
			t.Fatalf("%s: TLS 1.3 record %d does not open: %v", cs.name(), i, err)
		}
		if len(pt) == 0 || pt[len(pt)-1] != 0x17 {
			t.Fatalf("%s: TLS 1.3 record %d inner type is not application data", cs.name(), i)
		}
		if len(pt)-1 > MaxRecordPayload-1 {
			t.Fatalf("%s: TLS 1.3 record %d carries %d bytes, above the record limit", cs.name(), i, len(pt)-1)
		}
		plain = append(plain, pt[:len(pt)-1]...)
	}
	return plain, len(records)
}

func b1ParseFrames(t *testing.T, plain []byte) []b1Frame {
	t.Helper()
	var frames []b1Frame
	for len(plain) > 0 {
		if len(plain) < h2FrameHeaderLen {
			t.Fatalf("truncated HTTP/2 frame header: %d bytes left", len(plain))
		}
		n := int(plain[0])<<16 | int(plain[1])<<8 | int(plain[2])
		if len(plain) < h2FrameHeaderLen+n {
			t.Fatalf("truncated HTTP/2 frame: need %d bytes, have %d", h2FrameHeaderLen+n, len(plain))
		}
		frames = append(frames, b1Frame{
			typ:      plain[3],
			flags:    plain[4],
			streamID: (uint32(plain[5])<<24 | uint32(plain[6])<<16 | uint32(plain[7])<<8 | uint32(plain[8])) & 0x7fffffff,
			payload:  plain[h2FrameHeaderLen : h2FrameHeaderLen+n],
		})
		plain = plain[h2FrameHeaderLen+n:]
	}
	return frames
}

func b1DecodeHeaders(t *testing.T, frames []b1Frame) [][2]string {
	t.Helper()
	dec := NewHpackDecoder()
	for _, f := range frames {
		if f.typ != H2FrameHeaders || f.streamID != b1StreamID {
			continue
		}
		fields, err := dec.DecodeInto(nil, f.payload)
		if err != nil {
			t.Fatalf("response HEADERS do not decode: %v", err)
		}
		var kept [][2]string
		for _, kv := range fields {
			if kv[0] != "date" {
				kept = append(kept, kv)
			}
		}
		return kept
	}
	t.Fatal("no HEADERS frame for the response stream")
	return nil
}

func b1CheckResponse(t *testing.T, cs b1Case, label string, res b1Result) {
	t.Helper()
	body := b1Body(cs.size)
	frameLimit := H2DefaultMaxFrameSize
	var got, prefix []byte
	sawHeaders := false
	dataFrames := 0
	for i, f := range res.frames {
		switch f.streamID {
		case b1PrefixStreamID:
			prefix = append(prefix, f.payload...)
			continue
		case b1StreamID:
		default:
			t.Fatalf("%s %s: frame %d on unexpected stream %d", label, cs.name(), i, f.streamID)
		}
		switch f.typ {
		case H2FrameHeaders:
			if sawHeaders || dataFrames > 0 {
				t.Fatalf("%s %s: HEADERS frame %d out of order", label, cs.name(), i)
			}
			if f.flags&H2FlagEndHeaders == 0 || f.flags&H2FlagEndStream != 0 {
				t.Fatalf("%s %s: HEADERS flags %#x", label, cs.name(), f.flags)
			}
			sawHeaders = true
		case H2FrameData:
			if !sawHeaders {
				t.Fatalf("%s %s: DATA before HEADERS", label, cs.name())
			}
			if len(f.payload) == 0 || len(f.payload) > frameLimit {
				t.Fatalf("%s %s: DATA frame %d carries %d bytes", label, cs.name(), i, len(f.payload))
			}
			got = append(got, f.payload...)
			dataFrames++
			last := len(got) == len(body)
			if (f.flags&H2FlagEndStream != 0) != last {
				t.Fatalf("%s %s: END_STREAM=%v on DATA frame %d at %d of %d bytes", label, cs.name(), f.flags&H2FlagEndStream != 0, i, len(got), len(body))
			}
		default:
			t.Fatalf("%s %s: unexpected frame type %d", label, cs.name(), f.typ)
		}
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("%s %s: DATA payload differs from the body (%d vs %d bytes)", label, cs.name(), len(got), len(body))
	}
	if want := b1PrefixFrame(cs.prefix); len(want) > 0 && !bytes.Equal(prefix, want[h2FrameHeaderLen:]) {
		t.Fatalf("%s %s: batch prefix frame damaged", label, cs.name())
	}
	if res.respOff != len(body) {
		t.Fatalf("%s %s: respOff %d, want %d", label, cs.name(), res.respOff, len(body))
	}
}

func b1Compare(t *testing.T, cs b1Case) (oldRes, newRes b1Result) {
	t.Helper()
	oldRes = b1Run(t, cs, b1EmitReference)
	newRes = b1Run(t, cs, b1EmitCurrent)
	b1CheckResponse(t, cs, "reference", oldRes)
	b1CheckResponse(t, cs, "current", newRes)
	if oldRes.streamWindow != newRes.streamWindow || oldRes.connWindow != newRes.connWindow {
		t.Fatalf("%s: windows after the response stream=%d conn=%d, reference stream=%d conn=%d", cs.name(), newRes.streamWindow, newRes.connWindow, oldRes.streamWindow, oldRes.connWindow)
	}
	if len(oldRes.headers) != len(newRes.headers) {
		t.Fatalf("%s: %d response header fields, reference %d", cs.name(), len(newRes.headers), len(oldRes.headers))
	}
	for i := range oldRes.headers {
		if oldRes.headers[i] != newRes.headers[i] {
			t.Fatalf("%s: header %d is %q, reference %q", cs.name(), i, newRes.headers[i], oldRes.headers[i])
		}
	}
	if newRes.records > oldRes.records {
		t.Fatalf("%s: %d TLS records, reference %d", cs.name(), newRes.records, oldRes.records)
	}
	return oldRes, newRes
}

func TestB1H2SealRecordAlignmentMatchesReference(t *testing.T) {
	sizes := []int{1, 16373, 16374, 16375, 16384, 32768, 65536, 1 << 20}
	prefixes := []int{b1NoBatch, 0, 100, MaxRecordPayload - 64, MaxRecordPayload - 1, MaxRecordPayload + 20000}
	windows := [][2]int64{{b1LargeWindow, b1LargeWindow}, {H2DefaultWindowSize, H2DefaultWindowSize}, {20000, 7000}}
	for _, size := range sizes {
		for _, tls12 := range []bool{false, true} {
			for _, borrowed := range []bool{false, true} {
				for _, prefix := range prefixes {
					for _, win := range windows {
						cs := b1Case{size: size, tls12: tls12, borrowed: borrowed, prefix: prefix, window: win[0], credit: win[1]}
						t.Run(cs.name(), func(t *testing.T) {
							oldRes, newRes := b1Compare(t, cs)
							if prefix != b1NoBatch || win[0] != b1LargeWindow {
								return
							}
							want := oldRes.records
							if size >= h2DirectSealMinBody {
								want -= b1ExpectedRecordsSaved
							}
							t.Logf("records %d, reference %d", newRes.records, oldRes.records)
							if newRes.records != want {
								t.Fatalf("%d TLS records, want %d (reference %d)", newRes.records, want, oldRes.records)
							}
						})
					}
				}
			}
		}
	}
}

func TestB1H2SealKeepsWriteBufWithinIOPool(t *testing.T) {
	for _, size := range []int{h2DirectSealMinBody, 32768, 65536, 100000} {
		for _, tls12 := range []bool{false, true} {
			for _, batch := range []bool{false, true} {
				cs := b1Case{size: size, tls12: tls12, borrowed: true, prefix: b1NoBatch, window: b1LargeWindow, credit: b1LargeWindow}
				if batch {
					cs.prefix = 0
				}
				t.Run(cs.name(), func(t *testing.T) {
					c := perfTLSSealConn(t, tls12)
					w := c.worker
					w.server = b1Server()
					c.h2.init(H2HeaderTableSize, h2HeaderListLimitFor(H2MaxHeaderListSize))
					c.h2.connWindow = cs.window
					c.writeBuf = make([]byte, 0, epollIOBufCap)
					stream := StreamPool.Get().(*H2Stream)
					stream.Reset()
					stream.ID = b1StreamID
					stream.Window.Store(cs.window)
					stream.resp.Reset()
					stream.req.Method = "GET"
					stream.resp.lazyReq = &stream.req
					stream.resp.Status(200).BytesNoCopy(b1Body(size))
					if batch {
						c.beginH2SealBatch(w)
					}
					done := c.h2EmitWindowed(w, stream, b1StreamID)
					if batch {
						c.endH2SealBatch(w)
					}
					if !done {
						t.Fatal("response did not finish in one pass")
					}
					if cap(c.writeBuf) > epollIOBufPoolMaxCap {
						t.Fatalf("writeBuf grew to %d bytes for a %d byte body, above the %d byte IO pool cap", cap(c.writeBuf), size, epollIOBufPoolMaxCap)
					}
					stream.Reset()
					StreamPool.Put(stream)
				})
			}
		}
	}
}

func TestB1H2SealRecordAlignmentRandom(t *testing.T) {
	seed := uint64(turbo.UnixNano())
	t.Logf("seed %d", seed)
	turbo.Seed(seed)
	cases := make([]b1Case, b1RandomCases)
	for i := range cases {
		prefix := b1NoBatch
		if turbo.Intn(2) == 1 {
			prefix = turbo.Intn(b1RandomMaxPrefix)
		}
		window := int64(b1RandomMinWindow + turbo.Intn(b1RandomMaxWindow))
		cases[i] = b1Case{
			size:     1 + turbo.Intn(b1RandomMaxBody),
			tls12:    turbo.Intn(2) == 1,
			borrowed: turbo.Intn(2) == 1,
			prefix:   prefix,
			window:   window,
			credit:   int64(b1RandomMinWindow + turbo.Intn(b1RandomMaxWindow)),
		}
	}
	for i, cs := range cases {
		t.Run(strconv.Itoa(i)+"/"+cs.name(), func(t *testing.T) {
			b1Compare(t, cs)
		})
	}
}

func FuzzB1H2SealRecordAlignment(f *testing.F) {
	f.Add(uint32(16384), uint16(0), uint32(b1LargeWindow), uint32(b1LargeWindow), uint8(0))
	f.Add(uint32(65536), uint16(16300), uint32(H2DefaultWindowSize), uint32(9000), uint8(3))
	f.Add(uint32(1<<20), uint16(16383), uint32(20000), uint32(7000), uint8(5))
	f.Fuzz(func(t *testing.T, size uint32, prefix uint16, window, credit uint32, flags uint8) {
		cs := b1Case{
			size:     1 + int(size%b1FuzzMaxBody),
			tls12:    flags&b1FuzzFlagTLS12 != 0,
			borrowed: flags&b1FuzzFlagBorrowed != 0,
			prefix:   b1NoBatch,
			window:   1 + int64(window%b1LargeWindow),
			credit:   1 + int64(credit%b1LargeWindow),
		}
		if flags&b1FuzzFlagBatch != 0 {
			cs.prefix = int(prefix)
		}
		if int64(cs.size)/cs.credit > b1MaxPasses/2 {
			cs.credit = int64(cs.size)
		}
		b1Compare(t, cs)
	})
}
