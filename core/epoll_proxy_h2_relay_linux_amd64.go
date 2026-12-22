//go:build linux && amd64

package core

import "strconv"

const (
	h2RelayHighWater = 128 << 10
	h2RelayLowWater  = 32 << 10
)

var proxyRefusedClientGone = proxyRefusal{499, "Client closed request"}

func (w *epollWorker) beginH2Relay(bc *backendConn, px *proxyExchange, p *h1Parser, contentLen int64) {
	stream, c := px.h2Stream, px.c
	if c.generation != px.cGen || c.fd < 0 || stream.abandoned {
		w.refuseResponse(bc, px, proxyRefusedClientGone)
		return
	}
	status, headers, hooked, hookOK := w.applyResponseHook(px, p.status, respHeaders{raw: p.hdr})
	if !hookOK {
		w.refuseResponse(bc, px, proxyRefusedHookFailed)
		return
	}
	if contentLen >= 0 || p.chunked {
		w.beginCapture(px, status, headers, hooked)
	}
	px.headersOut = true
	px.releaseAnsweredBackend(p.status)

	fillH2ProxyResponse(stream, status, w.headerStrings(headers), nil, "")
	fields := stream.resp.Headers
	if contentLen >= 0 {
		fields = append(fields, [2]string{"content-length", strconv.FormatInt(contentLen, 10)})
	}
	stream.dispatchGen = px.cGen
	stream.req.h2Stream = stream
	sw := c.newH2StreamWriter(&stream.req).(*epollH2StreamWriter)
	stream.resp.SetSW(sw)
	px.h2Relay = sw
	sw.pumpQueued = true
	_ = sw.WriteHeader(status, fields, stream.resp.ContentType)
	c.h2PumpTask(w, sw)
	if bc.rbuf.length() == 0 {
		w.flush(c)
	}
}

func (w *epollWorker) relayH2Chunk(bc *backendConn, px *proxyExchange, data []byte) {
	sw, c := px.h2Relay, px.c
	if sw == nil || !sw.relay(data) {
		w.be.closeConn(bc, errFPClientClosed)
		return
	}
	px.captureChunk(data)
	c.h2PumpTask(w, sw)
	if c.generation == px.cGen && c.fd >= 0 {
		w.flush(c)
	}
	limit := h2RelayHighWater
	if c.generation == px.cGen && c.fd >= 0 && sw.windowShut() {
		limit = h2RelayLowWater
	}
	if sw.pauseSourceAbove(limit, bc) {
		w.be.pauseBackendRead(bc)
	}
}

func (s *H2Stream) dropProxied() {
	px := s.proxied
	if px == nil {
		return
	}
	px.w.postTask(func(w *epollWorker) {
		bc := px.Exchange.bc
		if s.proxied != px || bc == nil || bc.cur != &px.Exchange {
			return
		}
		px.releaseAbandonedBackend()
		px.refusal = proxyRefusedClientGone
		w.be.closeConn(bc, errFPClientClosed)
	})
}

func (px *proxyExchange) releaseAbandonedBackend() {
	if px.b != nil {
		px.b.ActiveConns.Add(-1)
		px.b = nil
	}
}

func (w *epollWorker) finishH2Relay(px *proxyExchange, err error) {
	sw, stream, c := px.h2Relay, px.h2Stream, px.c
	streamID, gen := px.h2StreamID, px.cGen
	if err != nil {
		sw.resetWith(err)
	} else {
		w.storeCapture(px)
	}
	w.pxPut(px)
	c.finishH2Dispatch(w, gen, streamID, stream)
	if c.generation == gen && c.fd >= 0 {
		w.flush(c)
	}
}

func (sw *epollH2StreamWriter) relay(data []byte) bool {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.err != nil || sw.finished {
		return false
	}
	if sw.suppressBody {
		return true
	}
	if len(sw.pending)+len(data) > cap(sw.pending) {
		sw.compactLocked()
	}
	sw.pending = growPooled(sw.pending, data)
	return true
}

func (sw *epollH2StreamWriter) resetWith(err error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.err == nil {
		sw.err = err
		sw.sendRST = true
	}
}

func (sw *epollH2StreamWriter) pauseSourceAbove(limit int, bc *backendConn) bool {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.finished || sw.bufferedLocked() <= limit {
		return false
	}
	sw.resumeSource = func(w *epollWorker) { w.be.resumeBackendRead(bc) }
	return true
}

func (sw *epollH2StreamWriter) wakeDrainedSource() {
	if sw.resumeSource == nil {
		return
	}
	sw.mu.Lock()
	drained := sw.finished || sw.bufferedLocked() <= h2RelayLowWater
	sw.mu.Unlock()
	if drained {
		sw.wakeSource()
	}
}

func (sw *epollH2StreamWriter) wakeSource() {
	if resume := sw.resumeSource; resume != nil {
		sw.resumeSource = nil
		sw.w.postTask(resume)
	}
}
