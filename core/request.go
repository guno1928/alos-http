//go:build linux && amd64

package core

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Param stores one route parameter extracted during routing.
//
//	r.GET("/users/:id", func(req *core.Request, resp *core.Response) {
//	    id := req.Params[0].Value
//	    resp.String(id)
//	})
//
//	r.GET("/teams/:team/users/:user", func(req *core.Request, resp *core.Response) {
//	    team := req.Params[0].Value
//	    user := req.Params[1].Value
//	    resp.String(team + ":" + user)
//	})
type Param struct {
	Key   string
	Value string
}

// Request is the handler-facing view of an incoming request.
//
//	srv.Router.GET("/users/:id", func(req *core.Request, resp *core.Response) {
//	    resp.String(req.Method + " " + req.Path + " for " + req.ParamValue("id"))
//	})
//
//	srv.Router.POST("/echo", func(req *core.Request, resp *core.Response) {
//	    ct := req.Header("Content-Type")
//	    resp.SetHeader("X-Seen-Content-Type", ct)
//	    resp.Bytes(req.Body)
//	})
//
//	srv.Router.GET("/conn", func(req *core.Request, resp *core.Response) {
//	    resp.String(req.RemoteAddr)
//	})
type Request struct {
	Method  string
	Path    string
	RawPath string
	Query   string

	Proto      string
	Host       string
	Headers    [][2]string
	ParamCount int

	Body      []byte
	ctx       context.Context
	cancelSrc *cancelSlot
	server    *Server
	h2Stream  *H2Stream

	swFactory       streamWriterFactory
	RemoteAddr      string
	store           map[string]any
	StreamID        uint32
	headerCacheMask uint32
	TLSVersion      uint16
	expect          h1Expect
	IsH2            bool
	IsTLS           bool
	hijacked        bool
	h2WebSocket     bool
	connTakenOver   bool
	aliasesReadBuf  bool
	queryParsed     bool
	formParsed      bool
	filesParsed     bool
	cookiesParsed   bool

	peerAddr        string
	ownedRemoteAddr string
	promoteBuf      []byte
	promoteOff      int

	peerCerts    []*x509.Certificate
	ja4          string
	cookiesCache []Cookie
	streamCORS   streamCORSPolicy

	StreamWriter StreamWriter
	conn         net.Conn
	h2Tunnel     *h2StreamConn
	bodyStream   *BodyReader
	tlsReader    *TrafficAEAD
	tlsWriter    *TrafficAEAD

	attachConn    func(*Request) net.Conn
	hdrBuf        []byte
	hijackReadBuf []byte
	queryCache    map[string][]string

	trailers   [][2]string
	allow      string
	formCache  map[string][]string
	filesCache map[string][]FileHeader

	loopRateLimitRefusal rateLimitRefusal

	cachedCL      string
	cachedConn    string
	cachedTE      string
	cachedHost    string
	cachedAE      string
	cachedOrigin  string
	cachedXFF     string
	cachedXRI     string
	cachedAuth    string
	cachedUpgrade string
	cachedWSKey   string
	cachedWSVer   string

	Params [8]Param
}

// Context returns the request's context. Without SetContext it is cancelled
// when the client goes away, the server shuts down, or the request finishes.
// Middleware such as Timeout cancels this context to signal handlers that they
// should abort; handlers can select on Context().Done() to return early.
//
// Example: select { case <-req.Context().Done(): return; default: }
// Example: if err := req.Context().Err(); err != nil { resp.Status(503); return }
func (r *Request) Context() context.Context {
	if r.ctx != nil {
		return r.ctx
	}
	return r.cancelSlot().state()
}

// SetContext sets the request context. It is primarily used by middleware to
// attach deadlines or cancellation to a request.
//
// Example: ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second); defer cancel(); req.SetContext(ctx)
// Example: req.SetContext(context.WithValue(req.Context(), traceKey, traceID))
func (r *Request) SetContext(ctx context.Context) {
	r.ctx = ctx
}

const (
	headerCacheContentLength uint32 = 1 << iota
	headerCacheConnection
	headerCacheTransferEncoding
	headerCacheHost
	headerCacheAcceptEncoding
	headerCacheOrigin
	headerCacheXForwardedFor
	headerCacheXRealIP
	headerCacheAuthorization
	headerCacheUpgrade
	headerCacheWSKey
	headerCacheWSVersion
)

type streamWriterFactory interface {
	newStreamWriter(req *Request) StreamWriter
}

const (
	TLSVersion12 uint16 = 0x0303
	TLSVersion13 uint16 = 0x0304
)

// Reset clears the request to its zero state, including headers, body,
// params, and cached lookups, so it can be reused from a connection pool.
func (r *Request) Reset() {
	r.Method = ""
	r.Path = ""
	r.RawPath = ""
	r.Query = ""
	r.Proto = ""
	r.Host = ""
	r.RemoteAddr = ""
	clear(r.Headers)
	if cap(r.Headers) > 128 {
		r.Headers = make([][2]string, 0, 16)
	} else {
		r.Headers = r.Headers[:0]
	}
	r.Body = shrinkBuffer(r.Body, 1024)
	r.StreamID = 0
	r.IsH2 = false
	r.IsTLS = false
	r.TLSVersion = 0
	r.peerCerts = nil
	r.ja4 = ""
	r.peerAddr = ""
	for i := 0; i < r.ParamCount && i < len(r.Params); i++ {
		r.Params[i] = Param{}
	}
	r.ParamCount = 0
	r.StreamWriter = nil
	r.swFactory = nil
	r.h2Stream = nil
	r.bodyStream = nil
	r.conn = nil
	r.tlsReader = nil
	r.tlsWriter = nil
	r.hdrBuf = nil
	r.aliasesReadBuf = false
	r.ownedRemoteAddr = ""
	r.promoteBuf = nil
	r.promoteOff = 0
	r.hijacked = false
	r.h2WebSocket = false
	r.h2Tunnel = nil
	r.expect = h1ExpectNone
	r.trailers = nil
	r.allow = ""
	if r.headerCacheMask != 0 {
		r.clearCachedHeaders()
	}
	r.server = nil
	r.attachConn = nil
	r.connTakenOver = false
	r.hijackReadBuf = nil
	r.resetParsedCaches()
	r.ctx = nil
	r.finishContext()
	if len(r.store) > 0 {
		clear(r.store)
	}
}

func (r *Request) clearCachedHeaders() {
	mask := r.headerCacheMask
	if mask&headerCacheContentLength != 0 {
		r.cachedCL = ""
	}
	if mask&headerCacheConnection != 0 {
		r.cachedConn = ""
	}
	if mask&headerCacheTransferEncoding != 0 {
		r.cachedTE = ""
	}
	if mask&headerCacheHost != 0 {
		r.cachedHost = ""
	}
	if mask&headerCacheAcceptEncoding != 0 {
		r.cachedAE = ""
	}
	if mask&headerCacheOrigin != 0 {
		r.cachedOrigin = ""
	}
	if mask&headerCacheXForwardedFor != 0 {
		r.cachedXFF = ""
	}
	if mask&headerCacheXRealIP != 0 {
		r.cachedXRI = ""
	}
	if mask&headerCacheAuthorization != 0 {
		r.cachedAuth = ""
	}
	if mask&headerCacheUpgrade != 0 {
		r.cachedUpgrade = ""
	}
	if mask&headerCacheWSKey != 0 {
		r.cachedWSKey = ""
	}
	if mask&headerCacheWSVersion != 0 {
		r.cachedWSVer = ""
	}
	r.headerCacheMask = 0
}

func (r *Request) resetFastH1() {
	r.aliasesReadBuf = false
	r.peerAddr = ""
	clear(r.Headers)
	r.Headers = r.Headers[:0]
	r.Body = shrinkBuffer(r.Body, 1024)
	for i := 0; i < r.ParamCount && i < len(r.Params); i++ {
		r.Params[i] = Param{}
	}
	r.ParamCount = 0
	r.RawPath = ""
	r.Query = ""
	r.hijacked = false
	r.h2WebSocket = false
	r.h2Tunnel = nil
	r.expect = h1ExpectNone
	r.trailers = nil
	r.allow = ""
	if r.headerCacheMask != 0 {
		r.clearCachedHeaders()
	}
	r.attachConn = nil
	r.connTakenOver = false
	r.hijackReadBuf = nil
	r.resetParsedCaches()
	r.ctx = nil
	r.finishContext()
	if len(r.store) > 0 {
		clear(r.store)
	}
}

func (r *Request) resetConnIdentity() {
	r.resetFastH1()
	r.Method = ""
	r.Path = ""
	r.Proto = ""
	r.Host = ""
	r.RemoteAddr = ""
	r.ownedRemoteAddr = ""
	r.peerCerts = nil
	r.ja4 = ""
	r.TLSVersion = 0
	r.IsTLS = false
	r.IsH2 = false
	r.StreamID = 0
	r.bodyStream = nil
}

func (r *Request) ensureConn() net.Conn {
	if r.conn != nil {
		return r.conn
	}
	if r.attachConn == nil {
		return nil
	}
	return r.attachConn(r)
}

func (r *Request) cacheHeaderLookup(bit uint32, slot *string, name string) string {
	if r.headerCacheMask&bit != 0 {
		return *slot
	}
	*slot, _ = r.findHeader(name)
	r.headerCacheMask |= bit
	return *slot
}

func (r *Request) findHeader(name string) (string, bool) {
	for i := range r.Headers {
		if h := &r.Headers[i]; len(h[0]) == len(name) && EqualFoldASCII(h[0], name) {
			return h[1], true
		}
	}
	return "", false
}

func (r *Request) hasHeader(name string) bool {
	_, found := r.findHeader(name)
	return found
}

func (r *Request) h1UpgradeFieldSeen() bool {
	return r.headerCacheMask&headerCacheUpgrade != 0
}

func (r *Request) takeLoopRateLimitRefusal() rateLimitRefusal {
	refusal := r.loopRateLimitRefusal
	if refusal.refused() {
		r.loopRateLimitRefusal = rateLimitRefusal{}
	}
	return refusal
}

// HijackConn hands the connection to the handler for protocols that need raw I/O.
//
//	srv.Router.GET("/raw", func(req *core.Request, resp *core.Response) {
//	    conn := req.HijackConn()
//	    if conn == nil {
//	        resp.Status(500).String("hijack failed")
//	        return
//	    }
//	    defer conn.Close()
//	    _, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nraw"))
//	})
func (r *Request) HijackConn() net.Conn {
	r.hijacked = true
	if r.conn == nil {
		r.ensureConn()
	}
	if r.conn == nil {
		return nil
	}
	if r.tlsReader != nil && r.tlsWriter != nil {
		if len(r.hdrBuf) < 5 {
			return nil
		}
		return &aead13Conn{
			conn:    r.conn,
			reader:  r.tlsReader,
			writer:  r.tlsWriter,
			hdrBuf:  r.hdrBuf,
			readBuf: append([]byte(nil), r.hijackReadBuf...),
		}
	}
	return r.conn
}

type aead13Conn struct {
	conn   net.Conn
	reader *TrafficAEAD
	writer *TrafficAEAD
	hdrBuf []byte

	mu      sync.Mutex
	readBuf []byte
	readOff int
}

func (c *aead13Conn) Read(p []byte) (int, error) {
	if c.readOff < len(c.readBuf) {
		n := copy(p, c.readBuf[c.readOff:])
		c.readOff += n
		return n, nil
	}
	const maxSkips = 16
	for skip := 0; skip < maxSkips; skip++ {
		hdr := c.hdrBuf[:5]
		if _, err := io.ReadFull(c.conn, hdr); err != nil {
			return 0, err
		}
		ct := hdr[0]
		length := int(hdr[3])<<8 | int(hdr[4])
		if length > MaxRecordSize {
			return 0, ErrRecordTooLarge
		}
		bp := RecordBufPool.Get().(*[]byte)
		if cap(*bp) < length {
			*bp = make([]byte, length)
		}
		payload := (*bp)[:length]
		if _, err := io.ReadFull(c.conn, payload); err != nil {
			*bp = (*bp)[:0]
			RecordBufPool.Put(bp)
			return 0, err
		}
		if ct == 0x14 {
			*bp = (*bp)[:0]
			RecordBufPool.Put(bp)
			continue
		}
		pt, err := c.reader.Decrypt(payload)
		if err != nil {
			*bp = (*bp)[:0]
			RecordBufPool.Put(bp)
			return 0, err
		}
		content, contentType, err := StripInnerPlaintext(pt)
		if err != nil {
			*bp = (*bp)[:0]
			RecordBufPool.Put(bp)
			return 0, err
		}
		if contentType == 0x15 {
			*bp = (*bp)[:0]
			RecordBufPool.Put(bp)
			return 0, io.EOF
		}
		if contentType != 0x17 {
			err := c.handlePostHandshake(contentType, content)
			*bp = (*bp)[:0]
			RecordBufPool.Put(bp)
			if err != nil {
				return 0, err
			}
			continue
		}
		n := copy(p, content)
		if n < len(content) {
			c.readBuf = append(c.readBuf[:0], content[n:]...)
			c.readOff = 0
		}
		*bp = (*bp)[:0]
		RecordBufPool.Put(bp)
		return n, nil
	}
	return 0, ErrTruncated
}

func (c *aead13Conn) handlePostHandshake(contentType byte, msg []byte) error {
	if contentType != tlsRecHandshake {
		return errTLSUnexpectedRecord
	}
	requested, _, ok := parseKeyUpdate(msg)
	if !ok || !c.reader.advanceGeneration() {
		return errTLSUnexpectedRecord
	}
	if !requested {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sendKeyUpdate()
}

func (c *aead13Conn) sendKeyUpdate() error {
	rec, ok := appendKeyUpdateRecord(nil, c.writer)
	if !ok {
		return errTLSRekeyFailed
	}
	return writeFull(c.conn, rec)
}

func (c *aead13Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writer.keyWornOut() {
		if err := c.sendKeyUpdate(); err != nil {
			return 0, err
		}
	}
	err := WriteAppData(c.conn, c.writer, p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *aead13Conn) Close() error                       { return c.conn.Close() }
func (c *aead13Conn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *aead13Conn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *aead13Conn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *aead13Conn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *aead13Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// Header returns the first matching request header using ASCII case folding.
//
//	auth := req.Header("Authorization")
//	contentType := req.Header("content-type")
//	origin := req.Header("Origin")
func (r *Request) Header(name string) string {
	switch len(name) {
	case 4:
		if EqualFoldASCII(name, "Host") {
			return r.cacheHeaderLookup(headerCacheHost, &r.cachedHost, "Host")
		}
	case 6:
		if EqualFoldASCII(name, "Origin") {
			return r.cacheHeaderLookup(headerCacheOrigin, &r.cachedOrigin, "Origin")
		}
	case 7:
		if EqualFoldASCII(name, "Upgrade") {
			return r.cacheHeaderLookup(headerCacheUpgrade, &r.cachedUpgrade, "Upgrade")
		}
	case 9:
		if EqualFoldASCII(name, "X-Real-IP") {
			return r.cacheHeaderLookup(headerCacheXRealIP, &r.cachedXRI, "X-Real-IP")
		}
	case 10:
		if EqualFoldASCII(name, "Connection") {
			return r.cacheHeaderLookup(headerCacheConnection, &r.cachedConn, "Connection")
		}
	case 13:
		if EqualFoldASCII(name, "Authorization") {
			return r.cacheHeaderLookup(headerCacheAuthorization, &r.cachedAuth, "Authorization")
		}
	case 14:
		if EqualFoldASCII(name, "Content-Length") {
			return r.cacheHeaderLookup(headerCacheContentLength, &r.cachedCL, "Content-Length")
		}
	case 15:
		if EqualFoldASCII(name, "Accept-Encoding") {
			return r.cacheHeaderLookup(headerCacheAcceptEncoding, &r.cachedAE, "Accept-Encoding")
		}
		if EqualFoldASCII(name, "X-Forwarded-For") {
			return r.cacheHeaderLookup(headerCacheXForwardedFor, &r.cachedXFF, "X-Forwarded-For")
		}
	case 17:
		if EqualFoldASCII(name, "Transfer-Encoding") {
			return r.cacheHeaderLookup(headerCacheTransferEncoding, &r.cachedTE, "Transfer-Encoding")
		}
		if EqualFoldASCII(name, "Sec-WebSocket-Key") {
			return r.cacheHeaderLookup(headerCacheWSKey, &r.cachedWSKey, "Sec-WebSocket-Key")
		}
	case 21:
		if EqualFoldASCII(name, "Sec-WebSocket-Version") {
			return r.cacheHeaderLookup(headerCacheWSVersion, &r.cachedWSVer, "Sec-WebSocket-Version")
		}
	}
	value, _ := r.findHeader(name)
	return value
}

func (r *Request) LastEventID() string { return r.Header("last-event-id") }

// ParamValue returns a named route parameter.
//
//	r.GET("/users/:id", func(req *core.Request, resp *core.Response) {
//	    resp.String(req.ParamValue("id"))
//	})
//
//	r.GET("/users/:id/posts/:postID", func(req *core.Request, resp *core.Response) {
//	    resp.String(req.ParamValue("id") + "/" + req.ParamValue("postID"))
//	})
//
// The value is the path segment exactly as the client sent it. It is not
// percent-decoded: /users/a%20b gives "a%20b". Use url.PathUnescape to decode it.
func (r *Request) ParamValue(name string) string {
	for i := 0; i < r.ParamCount; i++ {
		if r.Params[i].Key == name {
			return r.Params[i].Value
		}
	}
	return ""
}

// SetParam appends a synthetic route parameter.
//
//	r.Use(func(next core.HandlerFunc) core.HandlerFunc {
//	    return func(req *core.Request, resp *core.Response) {
//	        req.SetParam("tenant", "default")
//	        next(req, resp)
//	    }
//	})
func (r *Request) SetParam(key, value string) {
	if r.ParamCount < len(r.Params) {
		r.Params[r.ParamCount] = Param{Key: key, Value: value}
		r.ParamCount++
	}
}

// Set stores a request-scoped value under key for later retrieval with Get.
//
//	req.Set("userID", 42)
//	req.Set("role", "admin")
func (r *Request) Set(key string, value any) {
	if r.store == nil {
		r.store = make(map[string]any)
	}
	r.store[key] = value
}

// Get returns the request-scoped value stored under key and whether it was present.
//
//	if v, ok := req.Get("userID"); ok {
//	    id := v.(int)
//	    _ = id
//	}
func (r *Request) Get(key string) (any, bool) {
	if r.store == nil {
		return nil, false
	}
	v, ok := r.store[key]
	return v, ok
}

// GetString returns the request-scoped value stored under key as a string, or "" if absent or not a string.
//
//	role := req.GetString("role")
func (r *Request) GetString(key string) string {
	if r.store == nil {
		return ""
	}
	v, ok := r.store[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func (r *Request) resetParsedCaches() {
	if r.queryParsed {
		r.queryParsed = false
		clear(r.queryCache)
	}
	if r.formParsed {
		r.formParsed = false
		clear(r.formCache)
	}
	if r.filesParsed {
		r.filesParsed = false
		clear(r.filesCache)
	}
	if r.cookiesParsed {
		r.cookiesParsed = false
		clear(r.cookiesCache)
		r.cookiesCache = r.cookiesCache[:0]
	}
}

func (r *Request) detachLazyCaches() {
	r.cookiesCache = nil
	r.cookiesParsed = false
	r.queryCache = nil
	r.queryParsed = false
	r.formCache = nil
	r.formParsed = false
	r.filesCache = nil
	r.filesParsed = false
	r.promoteBuf = nil
	r.promoteOff = 0
	r.hijackReadBuf = nil
}

func (r *Request) parseCookiesLazy() {
	if r.cookiesParsed {
		return
	}
	r.cookiesParsed = true
	r.cookiesCache = r.cookiesCache[:0]
	for i := range r.Headers {
		if !headerNameIs(r.Headers[i][0], "cookie") {
			continue
		}
		r.cookiesCache = appendCookieHeader(r.cookiesCache, r.Headers[i][1], maxCookiePairs)
		if len(r.cookiesCache) >= maxCookiePairs {
			return
		}
	}
}

// Cookie returns the value of the named request cookie, or "" if not present.
//
//	session := req.Cookie("session")
//	theme := req.Cookie("theme")
func (r *Request) Cookie(name string) string {
	r.parseCookiesLazy()
	for i := range r.cookiesCache {
		if r.cookiesCache[i].Name == name {
			return r.cookiesCache[i].Value
		}
	}
	return ""
}

// Cookies returns all cookies parsed from the request Cookie header.
//
//	for _, c := range req.Cookies() {
//	    _ = c.Name
//	    _ = c.Value
//	}
func (r *Request) Cookies() []Cookie {
	r.parseCookiesLazy()
	return r.cookiesCache
}

func (r *Request) parseQueryLazy() {
	if r.queryParsed {
		return
	}
	r.queryParsed = true
	if r.Query == "" {
		return
	}
	r.queryCache = parseQueryString(r.Query)
}

// QueryParam returns the first value of the named URL query parameter, or "" if absent.
//
//	page := req.QueryParam("page")
//	q := req.QueryParam("q")
func (r *Request) QueryParam(key string) string {
	if !r.queryParsed && len(r.Query) <= queryScanMaxLen {
		return firstQueryValue(r.Query, key)
	}
	r.parseQueryLazy()
	vals := r.queryCache[key]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// QueryParamAll returns all values of the named URL query parameter.
//
//	tags := req.QueryParamAll("tag")
func (r *Request) QueryParamAll(key string) []string {
	r.parseQueryLazy()
	return r.queryCache[key]
}

// QueryParams returns all parsed URL query parameters keyed by name.
//
//	params := req.QueryParams()
//	first := params["id"]
func (r *Request) QueryParams() map[string][]string {
	r.parseQueryLazy()
	return r.queryCache
}

func (r *Request) parseFormLazy() {
	if r.formParsed {
		return
	}
	ct := r.Header("Content-Type")
	if hasPrefixFold(ct, "multipart/form-data") {
		r.parseFilesLazy()
		r.formParsed = true
		return
	}
	r.formParsed = true
	if hasPrefixFold(ct, "application/x-www-form-urlencoded") {
		r.formCache = parseFormURLEncoded(r.Body)
	}
}

func (r *Request) parseFilesLazy() {
	if r.filesParsed {
		return
	}
	r.filesParsed = true
	boundary := multipartBoundary(r.Header("Content-Type"))
	if boundary == "" {
		return
	}
	vals, files, err := parseMultipartInMem(r.Body, boundary)
	if err != nil {
		return
	}
	if !r.formParsed {
		r.formParsed = true
		r.formCache = vals
	}
	r.filesCache = files
}

// FormValue returns the first value of the named field from an application/x-www-form-urlencoded body.
//
//	name := req.FormValue("name")
//	email := req.FormValue("email")
func (r *Request) FormValue(key string) string {
	if !r.formParsed && len(r.Body) <= queryScanMaxLen && hasPrefixFold(r.Header("Content-Type"), "application/x-www-form-urlencoded") {
		return strings.Clone(firstQueryValue(UnsafeString(r.Body), key))
	}
	r.parseFormLazy()
	vals := r.formCache[key]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// FormFile returns the first uploaded file for the named field of a multipart/form-data body, and whether it was present.
//
//	if fh, ok := req.FormFile("avatar"); ok {
//	    _ = fh.Filename
//	}
func (r *Request) FormFile(field string) (FileHeader, bool) {
	r.parseFilesLazy()
	files := r.filesCache[field]
	if len(files) == 0 {
		return FileHeader{}, false
	}
	return files[0], true
}

// BindJSON unmarshals the JSON request body into v.
//
//	var body struct {
//	    Name string `json:"name"`
//	}
//	if err := req.BindJSON(&body); err != nil {
//	    resp.Status(400).String("bad json")
//	    return
//	}
func (r *Request) BindJSON(v any) error {
	return bindJSON(r.Body, v)
}
