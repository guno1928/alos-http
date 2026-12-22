//go:build linux && amd64

package core

const proxyCaptureBudget = 64 << 20

type proxyCapture struct {
	status  int
	headers [][2]string
	hooked  *ProxyResponse
	body    []byte
}

func (w *epollWorker) beginCapture(px *proxyExchange, status int, headers respHeaders, hooked *ProxyResponse) {
	if !px.mayCache || !w.proxyWouldCache(px, status, headers, hooked) {
		return
	}
	px.capture = &proxyCapture{
		status:  status,
		headers: append([][2]string(nil), w.headerStrings(headers)...),
		hooked:  hooked,
	}
}

func (w *epollWorker) proxyWouldCache(px *proxyExchange, status int, headers respHeaders, hooked *ProxyResponse) bool {
	if hooked != nil && hooked.cacheSuppressed {
		return false
	}
	if hooked != nil && hooked.cacheRequested {
		return true
	}
	if !px.reqCacheOK {
		return false
	}
	stored := w.headerStrings(headers)
	if !proxyCacheResponseAllowed(stored) {
		return false
	}
	_, ok := px.cache.shouldCache(px.cache.config.Load(), px.method, px.cacheKey, status, stored)
	return ok
}

func (px *proxyExchange) captureChunk(data []byte) {
	capture := px.capture
	if capture == nil {
		return
	}
	need := len(capture.body) + len(data)
	limit := px.cache.maxCacheableSize()
	if limit <= 0 {
		limit = proxyCaptureBudget
	}
	if int64(need) > limit || px.pe.captured.Load()+int64(len(data)) > proxyCaptureBudget {
		px.dropCapture()
		return
	}
	px.pe.captured.Add(int64(len(data)))
	capture.body = growPooled(capture.body, data)
}

func (w *epollWorker) storeCapture(px *proxyExchange) {
	if capture := px.capture; capture != nil {
		w.proxyMaybeCache(px, capture.status, respHeaders{str: capture.headers}, capture.body, capture.hooked)
	}
}

func (px *proxyExchange) dropCapture() {
	capture := px.capture
	if capture == nil {
		return
	}
	px.capture = nil
	px.pe.captured.Add(-int64(len(capture.body)))
	recycleBodyBuf(capture.body)
}
