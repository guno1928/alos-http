//go:build linux && amd64

package core

import "strconv"

const fpH2MaxWindow = 1<<31 - 1

const fpH2MaxStreamID = 1<<31 - 1

func h2WindowFits(window, delta int32) bool {
	sum := int64(window) + int64(delta)
	return sum <= fpH2MaxWindow && sum >= -fpH2MaxWindow-1
}

const (
	h2FrameData         = 0x0
	h2FrameHeaders      = 0x1
	h2FramePriority     = 0x2
	h2FrameRSTStream    = 0x3
	h2FrameSettings     = 0x4
	h2FramePushPromise  = 0x5
	h2FramePing         = 0x6
	h2FrameGoAway       = 0x7
	h2FrameWindowUpdate = 0x8
	h2FrameContinuation = 0x9

	h2FlagEndStream  = 0x1
	h2FlagEndHeaders = 0x4
	h2FlagAck        = 0x1
	h2FlagPadded     = 0x8
	h2FlagPriority   = 0x20

	h2SettingsHeaderTableSize   = 0x1
	h2SettingsMaxConcurrent     = 0x3
	h2SettingsInitialWindowSize = 0x4
	h2SettingsMaxFrameSize      = 0x5

	h2DefaultWindow     = 65535
	h2MaxFrameSize      = 16384
	h2ConnWindowBump    = 1 << 30
	h2DefaultConcurrent = 100
)

var h2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

var h2RSTCancelPayload = []byte{0, 0, 0, 8}

type h2Stream struct {
	id         uint32
	ex         *Exchange
	sendWindow int32
	gotHeaders bool
	status     int
	headers    [][2]string
	body       []byte
	bodyRem    []byte
	bodyEOF    bool
	endSent    bool
	ended      bool
}

type h2Conn struct {
	enc             hpackEncoder
	dec             hpackDecoder
	streams         map[uint32]*h2Stream
	pending         []*Exchange
	nextID          uint32
	maxConcurrent   uint32
	peerInitWindow  int32
	connSendWindow  int32
	connRecvWindow  int32
	maxFrameSize    int
	goAway          bool
	headerAssembly  []byte
	continuation    uint32
	continuationEnd bool
	prefaceSent     bool
}

type h2Proto struct{}

func (c *backendConn) h2init() {
	c.h2 = &h2Conn{
		streams:        make(map[uint32]*h2Stream),
		nextID:         1,
		maxConcurrent:  h2DefaultConcurrent,
		peerInitWindow: h2DefaultWindow,
		connSendWindow: h2DefaultWindow,
		connRecvWindow: h2ConnWindowBump,
		maxFrameSize:   h2MaxFrameSize,
	}
	c.h2.dec.init(4096, c.be.cfg.MaxHeaderBytes)
}

func (h *h2Proto) connReady(c *backendConn) error {
	if c.h2 == nil {
		c.h2init()
	}
	hc := c.h2
	c.send(h2Preface)
	c.send(h2BuildSettings())
	c.send(h2WindowUpdateFrame(0, h2ConnWindowBump-h2DefaultWindow))
	hc.prefaceSent = true
	h.flushPending(c)
	c.be.flushWrites(c)
	return nil
}

func (h *h2Proto) attach(c *backendConn) error {
	return nil
}

const h2StatusDigits = 3

func parseH2Status(value string) (int, bool) {
	if len(value) != h2StatusDigits {
		return 0, false
	}
	status := 0
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
		status = status*10 + int(value[i]-'0')
	}
	return status, true
}

func (h *h2Proto) flushPending(c *backendConn) {
	hc := c.h2
	for c.state != connClosed {
		if hc.nextID > fpH2MaxStreamID {
			h.retireExhausted(c)
			return
		}
		if len(hc.pending) == 0 || uint32(len(hc.streams)) >= hc.maxConcurrent || hc.goAway {
			return
		}
		ex := hc.pending[0]
		hc.pending[0] = nil
		hc.pending = hc.pending[1:]
		h.openStream(c, ex)
	}
}

func (h *h2Proto) retireExhausted(c *backendConn) {
	pending := c.h2.pending
	c.h2.pending = nil
	if c.be.h2conns[c.key] == c {
		delete(c.be.h2conns, c.key)
	}
	h.closeIfExhausted(c)
	for i, ex := range pending {
		pending[i] = nil
		if !ex.finished {
			c.be.startExchange(ex)
		}
	}
}

func (h *h2Proto) closeIfExhausted(c *backendConn) {
	hc := c.h2
	if hc.nextID > fpH2MaxStreamID && len(hc.streams) == 0 && len(hc.pending) == 0 && c.be.h2conns[c.key] != c {
		c.be.closeConn(c, nil)
	}
}

func (h *h2Proto) openStream(c *backendConn, ex *Exchange) {
	hc := c.h2
	id := hc.nextID
	hc.nextID += 2
	st := &h2Stream{id: id, ex: ex, sendWindow: hc.peerInitWindow}
	hc.streams[id] = st
	ex.h2st = st
	ex.bc = c

	hc.enc.reset(c.be.serBuf[:0])
	req := ex.req
	scheme := req.Scheme
	if scheme == "" {
		scheme = "https"
	}
	authority := req.HostHeader
	if authority == "" {
		authority = req.Authority
	}
	path := req.Path
	if path == "" {
		path = "/"
	}
	hc.enc.field(":method", req.Method)
	hc.enc.field(":scheme", scheme)
	hc.enc.field(":authority", authority)
	hc.enc.field(":path", path)
	for _, hd := range req.Headers {
		hc.enc.field(hd[0], hd[1])
	}
	if ex.body != nil && req.BodyLength > 0 {
		hc.enc.field("content-length", strconv.FormatInt(req.BodyLength, 10))
	}
	block := hc.enc.buf
	c.be.serBuf = block

	endStream := len(req.Body) == 0 && ex.body == nil
	h2WriteHeaders(c, id, block, endStream)
	st.endSent = endStream
	if ex.body != nil {
		c.be.flushWrites(c)
		if c.state != connClosed {
			c.be.requestBody(c, ex)
		}
		return
	}
	st.bodyRem = req.Body
	st.bodyEOF = true
	h.pumpBody(c, st)
	c.be.flushWrites(c)
}

func (h *h2Proto) sendBodyChunk(c *backendConn, ex *Exchange) {
	st := ex.h2st
	if st == nil || st.ended {
		return
	}
	if !ex.body.acceptChunk() {
		h.resetStream(c, st, H2ErrCancel, errFPBodySource)
		return
	}
	st.bodyRem = ex.body.chunk
	st.bodyEOF = ex.body.eof
	h.pumpBody(c, st)
	c.be.flushWrites(c)
	h.afterBodyPump(c, st)
}

func (h *h2Proto) resetStream(c *backendConn, st *h2Stream, code uint32, err error) {
	st.ended = true
	delete(c.h2.streams, st.id)
	c.forgetUpload(st.ex)
	var rst [h2FrameHeaderSize + 4]byte
	c.send(appendH2RSTStreamFrame(rst[:0], st.id, code))
	c.be.flushWrites(c)
	c.be.finish(st.ex, err)
	h.flushPending(c)
}

func (h *h2Proto) afterBodyPump(c *backendConn, st *h2Stream) {
	b := st.ex.body
	if b == nil || st.ended || c.state == connClosed || len(st.bodyRem) > 0 {
		return
	}
	b.done = st.endSent
	if !b.done {
		c.be.requestBody(c, st.ex)
	}
}

func (h *h2Proto) pumpBody(c *backendConn, st *h2Stream) {
	hc := c.h2
	for len(st.bodyRem) > 0 {
		max := int(st.sendWindow)
		if int(hc.connSendWindow) < max {
			max = int(hc.connSendWindow)
		}
		if max > hc.maxFrameSize {
			max = hc.maxFrameSize
		}
		if max <= 0 {
			return
		}
		chunk := st.bodyRem
		if len(chunk) > max {
			chunk = chunk[:max]
		}
		st.bodyRem = st.bodyRem[len(chunk):]
		st.sendWindow -= int32(len(chunk))
		hc.connSendWindow -= int32(len(chunk))
		last := len(st.bodyRem) == 0 && st.bodyEOF
		h2WriteData(c, st.id, chunk, last)
		st.endSent = st.endSent || last
	}
	if len(st.bodyRem) == 0 && st.bodyEOF && !st.endSent {
		h2WriteData(c, st.id, nil, true)
		st.endSent = true
	}
}

func (h *h2Proto) onData(c *backendConn, data []byte) error {
	c.rbuf.write(data)
	hc := c.h2
	for {
		buf := c.rbuf.unread()
		if len(buf) < 9 {
			return nil
		}
		length := int(buf[0])<<16 | int(buf[1])<<8 | int(buf[2])
		if length > 1<<20 {
			return errFPBadResponse
		}
		if len(buf) < 9+length {
			return nil
		}
		ftype := buf[3]
		flags := buf[4]
		streamID := uint32(buf[5]&0x7f)<<24 | uint32(buf[6])<<16 | uint32(buf[7])<<8 | uint32(buf[8])
		payload := buf[9 : 9+length]
		if err := h.handleFrame(c, ftype, flags, streamID, payload); err != nil {
			return err
		}
		c.rbuf.consume(9 + length)
		_ = hc
	}
}

func (h *h2Proto) handleFrame(c *backendConn, ftype, flags byte, streamID uint32, payload []byte) error {
	hc := c.h2
	if hc.continuation != 0 && ftype != h2FrameContinuation {
		return errFPBadResponse
	}
	switch ftype {
	case h2FrameSettings:
		if flags&h2FlagAck != 0 {
			return nil
		}
		if err := h.applySettings(c, payload); err != nil {
			return err
		}
		c.send(h2SettingsAck())
		c.be.flushWrites(c)
	case h2FrameWindowUpdate:
		if len(payload) != 4 {
			return errFPBadResponse
		}
		inc := int32(uint32(payload[0])<<24|uint32(payload[1])<<16|uint32(payload[2])<<8|uint32(payload[3])) & 0x7fffffff
		if streamID == 0 {
			if !h2WindowFits(hc.connSendWindow, inc) {
				return errFPBadResponse
			}
			hc.connSendWindow += inc
			h.resumeBodies(c)
		} else if st := hc.streams[streamID]; st != nil {
			if !h2WindowFits(st.sendWindow, inc) {
				h.resetStream(c, st, H2ErrFlowControl, errFPBadResponse)
				return nil
			}
			st.sendWindow += inc
			if len(st.bodyRem) > 0 {
				h.pumpBody(c, st)
				c.be.flushWrites(c)
				h.afterBodyPump(c, st)
			}
		}
	case h2FrameHeaders:
		return h.onHeaders(c, flags, streamID, payload)
	case h2FrameContinuation:
		return h.onContinuation(c, flags, streamID, payload)
	case h2FrameData:
		return h.onDataFrame(c, flags, streamID, payload)
	case h2FrameRSTStream:
		h.closeStream(c, streamID, errFPConnClosed)
	case h2FramePing:
		if flags&h2FlagAck == 0 {
			c.send(h2PingAck(payload))
			c.be.flushWrites(c)
		}
	case h2FrameGoAway:
		hc.goAway = true
	case h2FramePushPromise:
		return errFPBadResponse
	}
	return nil
}

func (h *h2Proto) applySettings(c *backendConn, payload []byte) error {
	hc := c.h2
	if len(payload)%6 != 0 {
		return errFPBadResponse
	}
	oldInit := hc.peerInitWindow
	for i := 0; i+6 <= len(payload); i += 6 {
		id := uint16(payload[i])<<8 | uint16(payload[i+1])
		val := uint32(payload[i+2])<<24 | uint32(payload[i+3])<<16 | uint32(payload[i+4])<<8 | uint32(payload[i+5])
		switch id {
		case h2SettingsMaxConcurrent:
			hc.maxConcurrent = val
		case h2SettingsInitialWindowSize:
			if val > fpH2MaxWindow {
				return errFPBadResponse
			}
			hc.peerInitWindow = int32(val)
		case h2SettingsMaxFrameSize:
			if val >= 16384 && val <= 1<<24-1 {
				hc.maxFrameSize = int(val)
			}
		case h2SettingsHeaderTableSize:
			hc.enc.reset(hc.enc.buf)
		}
	}
	if hc.peerInitWindow != oldInit {
		delta := hc.peerInitWindow - oldInit
		for _, st := range hc.streams {
			if !h2WindowFits(st.sendWindow, delta) {
				return errFPBadResponse
			}
			st.sendWindow += delta
		}
	}
	c.be.h2proto.flushPending(c)
	h.resumeBodies(c)
	return nil
}

func (h *h2Proto) resumeBodies(c *backendConn) {
	hc := c.h2
	wrote := false
	for _, st := range hc.streams {
		if !st.ended && len(st.bodyRem) > 0 {
			before := len(st.bodyRem)
			h.pumpBody(c, st)
			if len(st.bodyRem) != before {
				wrote = true
			}
		}
	}
	if wrote {
		c.be.flushWrites(c)
		for _, st := range hc.streams {
			h.afterBodyPump(c, st)
		}
	}
}

func (hc *h2Conn) unopenedStream(streamID uint32) bool {
	return streamID&1 == 0 || streamID >= hc.nextID && hc.streams[streamID] == nil
}

func (h *h2Proto) onHeaders(c *backendConn, flags byte, streamID uint32, payload []byte) error {
	hc := c.h2
	if hc.unopenedStream(streamID) {
		return errFPBadResponse
	}
	if flags&h2FlagPadded != 0 {
		if len(payload) < 1 {
			return errFPBadResponse
		}
		pad := int(payload[0])
		payload = payload[1:]
		if pad > len(payload) {
			return errFPBadResponse
		}
		payload = payload[:len(payload)-pad]
	}
	if flags&h2FlagPriority != 0 {
		if len(payload) < 5 {
			return errFPBadResponse
		}
		payload = payload[5:]
	}
	hc.headerAssembly = append(hc.headerAssembly[:0], payload...)
	if flags&h2FlagEndHeaders == 0 {
		hc.continuation = streamID
		hc.continuationEnd = flags&h2FlagEndStream != 0
		return nil
	}
	return h.completeHeaders(c, streamID, flags&h2FlagEndStream != 0)
}

const (
	fpMaxHeaderAssembly = 256 << 10
	h2FrameHeaderSize   = 9
)

func (h *h2Proto) onContinuation(c *backendConn, flags byte, streamID uint32, payload []byte) error {
	hc := c.h2
	if hc.continuation == 0 || hc.continuation != streamID {
		return errFPBadResponse
	}
	if len(hc.headerAssembly)+len(payload) > fpMaxHeaderAssembly {
		return errFPBadResponse
	}
	hc.headerAssembly = append(hc.headerAssembly, payload...)
	if flags&h2FlagEndHeaders == 0 {
		return nil
	}
	hc.continuation = 0
	return h.completeHeaders(c, streamID, hc.continuationEnd)
}

func (h *h2Proto) completeHeaders(c *backendConn, streamID uint32, endStream bool) error {
	hc := c.h2
	st := hc.streams[streamID]
	fields, malformed, err := hc.dec.decode(hc.headerAssembly, nil)
	if err != nil {
		return err
	}
	if st == nil {
		return nil
	}
	if malformed {
		h.resetStream(c, st, H2ErrProtocol, errFPBadResponse)
		return nil
	}
	for _, f := range fields {
		if f[0] == ":status" {
			status, ok := parseH2Status(f[1])
			if !ok {
				h.resetStream(c, st, H2ErrProtocol, errFPBadResponse)
				return nil
			}
			st.status = status
		} else if len(f[0]) > 0 && f[0][0] != ':' {
			st.headers = append(st.headers, f)
		}
	}
	st.gotHeaders = true
	if endStream {
		h.finishStream(c, st)
	}
	return nil
}

func (h *h2Proto) onDataFrame(c *backendConn, flags byte, streamID uint32, payload []byte) error {
	hc := c.h2
	if hc.unopenedStream(streamID) {
		return errFPBadResponse
	}
	consumed := len(payload)
	if flags&h2FlagPadded != 0 {
		if len(payload) < 1 {
			return errFPBadResponse
		}
		pad := int(payload[0])
		payload = payload[1:]
		if pad > len(payload) {
			return errFPBadResponse
		}
		payload = payload[:len(payload)-pad]
	}
	st := hc.streams[streamID]
	if st != nil && len(payload) > 0 {
		if len(st.body)+len(payload) > c.be.cfg.MaxResponseBody {
			return errFPBodyTooLarge
		}
		st.body = append(st.body, payload...)
	}
	if consumed > 0 {
		var wu [h2FrameHeaderSize + 4]byte
		c.send(putH2WindowUpdateFrame(wu[:], 0, int32(consumed)))
		if st != nil {
			c.send(putH2WindowUpdateFrame(wu[:], streamID, int32(consumed)))
		}
		c.be.flushWrites(c)
	}
	if flags&h2FlagEndStream != 0 && st != nil {
		h.finishStream(c, st)
	}
	return nil
}

func (h *h2Proto) finishStream(c *backendConn, st *h2Stream) {
	hc := c.h2
	if st.ended {
		return
	}
	st.ended = true
	delete(hc.streams, st.id)
	ex := st.ex
	c.forgetUpload(ex)
	if ex.body.incomplete() {
		c.send(h2Frame(h2FrameRSTStream, 0, st.id, h2RSTCancelPayload))
		c.be.flushWrites(c)
	}
	ex.resp.Status = st.status
	ex.resp.Headers = st.headers
	// HPACK already produced strings, and a reused exchange may still be
	// carrying an H1 parser's refs from an earlier response.
	ex.resp.hdrRaw = nil
	ex.resp.Body = st.body
	c.be.finish(ex, nil)
	h.flushPending(c)
	if len(hc.streams) == 0 && len(hc.pending) == 0 && !hc.goAway {
		if c.be.h2conns[c.key] != c {
			c.be.closeConn(c, nil)
		}
	}
}

func (h *h2Proto) closeStream(c *backendConn, streamID uint32, err error) {
	hc := c.h2
	st := hc.streams[streamID]
	if st == nil {
		return
	}
	delete(hc.streams, streamID)
	c.forgetUpload(st.ex)
	if !st.ended {
		st.ended = true
		c.be.failOrRetry(st.ex, err, c)
	}
	h.closeIfExhausted(c)
}

func (h *h2Proto) onPeerClose(c *backendConn) {
}

func (h *h2Proto) canIdle(c *backendConn) bool {
	return false
}

func (hc *h2Conn) failAll(l *beLoop, c *backendConn, err error) {
	for _, st := range hc.streams {
		if !st.ended {
			st.ended = true
			st.ex.wroteRequest = true
			l.failOrRetry(st.ex, err, c)
		}
	}
	hc.streams = map[uint32]*h2Stream{}
	for _, ex := range hc.pending {
		l.failOrRetry(ex, err, c)
	}
	hc.pending = nil
}

func h2BuildSettings() []byte {
	settings := []struct {
		id  uint16
		val uint32
	}{
		{h2SettingsInitialWindowSize, h2ConnWindowBump},
		{h2SettingsMaxFrameSize, h2MaxFrameSize},
		{h2SettingsHeaderTableSize, 4096},
	}
	payload := make([]byte, 0, len(settings)*6)
	for _, s := range settings {
		payload = append(payload, byte(s.id>>8), byte(s.id))
		payload = append(payload, byte(s.val>>24), byte(s.val>>16), byte(s.val>>8), byte(s.val))
	}
	return h2Frame(h2FrameSettings, 0, 0, payload)
}

func h2SettingsAck() []byte {
	return h2Frame(h2FrameSettings, h2FlagAck, 0, nil)
}

func h2PingAck(payload []byte) []byte {
	return h2Frame(h2FramePing, h2FlagAck, 0, payload)
}

func h2WindowUpdateFrame(streamID uint32, inc int32) []byte {
	return putH2WindowUpdateFrame(make([]byte, h2FrameHeaderSize+4), streamID, inc)
}

func putH2WindowUpdateFrame(dst []byte, streamID uint32, inc int32) []byte {
	dst = dst[:h2FrameHeaderSize+4]
	dst[0], dst[1], dst[2] = 0, 0, 4
	dst[3] = h2FrameWindowUpdate
	dst[4] = 0
	dst[5] = byte(streamID >> 24)
	dst[6] = byte(streamID >> 16)
	dst[7] = byte(streamID >> 8)
	dst[8] = byte(streamID)
	dst[9] = byte(inc >> 24)
	dst[10] = byte(inc >> 16)
	dst[11] = byte(inc >> 8)
	dst[12] = byte(inc)
	return dst
}

func h2WriteHeaders(c *backendConn, streamID uint32, block []byte, endStream bool) {
	flags := byte(h2FlagEndHeaders)
	if endStream {
		flags |= h2FlagEndStream
	}
	max := c.h2.maxFrameSize
	if len(block) <= max {
		c.send(h2Frame(h2FrameHeaders, flags, streamID, block))
		return
	}
	first := block[:max]
	rest := block[max:]
	c.send(h2Frame(h2FrameHeaders, flags&h2FlagEndStream, streamID, first))
	for len(rest) > max {
		c.send(h2Frame(h2FrameContinuation, 0, streamID, rest[:max]))
		rest = rest[max:]
	}
	c.send(h2Frame(h2FrameContinuation, h2FlagEndHeaders, streamID, rest))
}

func h2WriteData(c *backendConn, streamID uint32, chunk []byte, endStream bool) {
	flags := byte(0)
	if endStream {
		flags = h2FlagEndStream
	}
	c.send(h2Frame(h2FrameData, flags, streamID, chunk))
}

func h2Frame(ftype, flags byte, streamID uint32, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	n := len(payload)
	out[0] = byte(n >> 16)
	out[1] = byte(n >> 8)
	out[2] = byte(n)
	out[3] = ftype
	out[4] = flags
	out[5] = byte(streamID >> 24)
	out[6] = byte(streamID >> 16)
	out[7] = byte(streamID >> 8)
	out[8] = byte(streamID)
	copy(out[9:], payload)
	return out
}
