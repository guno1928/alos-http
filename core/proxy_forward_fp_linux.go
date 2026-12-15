//go:build linux && amd64

package core

import (
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	fpProxyBufferLimit   = 65536
	fpProxyPipeHighMark  = 256 << 10
	fpProxyPipeLowMark   = 64 << 10
	fpProxyBodyReadChunk = 16 << 10
)

type proxyClientError struct{ err error }

func (e *proxyClientError) Error() string { return e.err.Error() }

func (e *proxyClientError) Unwrap() error { return e.err }

func relayUpstreamBody(sw StreamWriter, body *UpstreamBody, status int, headers [][2]string, contentType string) error {
	if err := sw.WriteHeader(status, headers, contentType); err != nil {
		return &proxyClientError{err}
	}
	bp := FileReadBufPool.Get().(*[]byte)
	defer FileReadBufPool.Put(bp)
	for {
		n, err := body.Read(*bp)
		if n > 0 {
			if werr := sw.WriteChunk((*bp)[:n]); werr != nil {
				return &proxyClientError{werr}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return fpAttemptError(err, true, true)
		}
	}
	if err := sw.Flush(); err != nil {
		return &proxyClientError{err}
	}
	if err := sw.Close(); err != nil {
		return &proxyClientError{err}
	}
	return nil
}

func readUpstreamBody(body *UpstreamBody, limit int) ([]byte, error) {
	var buffered []byte
	for {
		if len(buffered) == cap(buffered) {
			buffered = slices.Grow(buffered, fpProxyBodyReadChunk)
		}
		n, err := body.Read(buffered[len(buffered):cap(buffered)])
		buffered = buffered[:len(buffered)+n]
		if len(buffered) > limit {
			return nil, errFPBodyTooLarge
		}
		if err == io.EOF {
			return buffered, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

var (
	fpProxyOnce   sync.Once
	fpProxyClient *fpClient
	fpProxyErr    error
)

func proxyUpstreamClient() (*fpClient, error) {
	fpProxyOnce.Do(func() {
		fpProxyClient, fpProxyErr = fpNew(fpConfig{})
	})
	return fpProxyClient, fpProxyErr
}

func fpProxyScheme(b *backend) string {
	if b.TLS {
		return "https"
	}
	return "http"
}

func fpProxyAuthority(addr string) string {
	if i := strings.Index(addr, "://"); i >= 0 {
		addr = addr[i+3:]
	}
	return strings.TrimSuffix(addr, "/")
}

func fpProxyPath(req *Request) string {
	if req.Query == "" {
		return req.Path
	}
	return req.Path + "?" + req.Query
}

func fpProxyHostHeader(req *Request, cfg *DomainConfig) string {
	if cfg.HostHeader != "" {
		return cfg.HostHeader
	}
	if cfg.PreserveHost {
		return req.Host
	}
	return ""
}

func fpProxyRequestHeaders(req *Request) [][2]string {
	out := make([][2]string, 0, len(req.Headers)+forwardingHeaderCount)
	nominated := connectionNominations(req.Headers)
	for _, h := range req.Headers {
		if isProxyFilteredHeaderFold(h[0]) || isHopByHopFold(h[0]) || nominated.nominates(h[0]) {
			continue
		}
		out = append(out, h)
	}
	return appendForwardingHeaderPairs(out, req)
}

func relayableResponseHeaders(headers [][2]string) [][2]string {
	out := make([][2]string, 0, len(headers))
	for _, h := range headers {
		if isHopByHopFold(h[0]) ||
			EqualFoldASCII(h[0], "content-length") ||
			EqualFoldASCII(h[0], "content-type") {
			continue
		}
		out = append(out, h)
	}
	return out
}

func fpResponseContentType(headers [][2]string) string {
	for _, h := range headers {
		if EqualFoldASCII(h[0], "content-type") {
			return h[1]
		}
	}
	return ""
}

func fpResponseContentLength(headers [][2]string) int64 {
	length := int64(-1)
	seen := false
	for _, h := range headers {
		switch len(h[0]) {
		case len("transfer-encoding"):
			if headerNameIs(h[0], "transfer-encoding") {
				return -1
			}
		case len("content-length"):
			if !seen && headerNameIs(h[0], "content-length") {
				seen = true
				length = fpParseContentLength(h[1])
			}
		}
	}
	return length
}

const fpOverflowFreeDigits = 18

func fpParseContentLength(value string) int64 {
	if len(value) == 0 || len(value) > fpOverflowFreeDigits {
		n, err := strconv.ParseUint(value, 10, 63)
		if err != nil {
			return -1
		}
		return int64(n)
	}
	var n int64
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int64(c-'0')
	}
	return n
}

func fpAttemptError(err error, wroteRequest, gotResponse bool) *proxyAttemptError {
	return &proxyAttemptError{
		err:          err,
		wroteRequest: wroteRequest,
		gotResponse:  gotResponse,
		timeout:      errors.Is(err, errFPTimeout),
	}
}

// forwardRequestFP is the epoll backed replacement for forwardRequest. It
// keeps the same signature so the call site can switch between them.
func (pe *ProxyEngine) forwardRequestFP(req *Request, resp *Response, b *backend, cfg *DomainConfig) error {
	client, err := proxyUpstreamClient()
	if err != nil {
		return err
	}

	host := stripPort(req.Host)
	cachePath := fpProxyPath(req)
	cacheableMethod := (req.Method == "GET" || req.Method == "HEAD") && proxyCacheHostCanonical(req)
	autoCacheAllowed := cacheableMethod && proxyCacheRequestAllowed(req)
	cache := pe.activeCache()
	cacheGen := cache.purgeGeneration()

	pipe := newRespPipe()
	pipe.high, pipe.low = fpProxyPipeHighMark, fpProxyPipeLowMark
	ex, head, body, err := client.openPipe(&UpstreamRequest{
		Scheme:      fpProxyScheme(b),
		Authority:   fpProxyAuthority(b.Addr),
		Method:      req.Method,
		Path:        fpProxyPath(req),
		HostHeader:  fpProxyHostHeader(req, cfg),
		Headers:     fpProxyRequestHeaders(req),
		Body:        req.Body,
		SkipVerify:  b.TLSSkipVerify,
		trust:       b.trust,
		DialTimeout: cfg.ConnectTimeout,
		ReadTimeout: cfg.ReadTimeout,
	}, pipe)
	if err != nil {
		return fpAttemptError(err, ex != nil && ex.wroteRequest, false)
	}
	defer body.Close()

	status := head.Status
	respHeaders := relayableResponseHeaders(head.Headers)
	contentType := fpResponseContentType(head.Headers)
	length := fpResponseContentLength(head.Headers)

	var sw StreamWriter
	if length < 0 || length > fpProxyBufferLimit {
		if sw = req.StreamWriter; sw == nil {
			sw = resp.ensureSW()
		}
	}
	if sw != nil {
		if length >= 0 {
			respHeaders = append(respHeaders,
				[2]string{"Content-Length", strconv.FormatInt(length, 10)})
		}
		return relayUpstreamBody(sw, body, status, respHeaders, contentType)
	}

	buffered, err := readUpstreamBody(body, client.cfg.MaxResponseBody)
	if err != nil {
		return fpAttemptError(err, true, true)
	}

	resp.Status(status)
	if contentType != "" {
		resp.ContentType = contentType
	}
	for i := range respHeaders {
		resp.SetHeader(respHeaders[i][0], respHeaders[i][1])
	}
	if len(buffered) > 0 {
		copy(resp.prepareBody(len(buffered)), buffered)
	}

	if autoCacheAllowed && cache != nil && proxyCacheResponseAllowed(respHeaders) {
		cache.put(req.Method, host, cachePath, status, respHeaders, contentType, buffered, cachePutOptions{generation: cacheGen})
	}
	return nil
}
