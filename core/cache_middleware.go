//go:build linux && amd64

package core

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/guno1928/alosmap"
	"github.com/guno1928/turbo"
)

// CacheConfig configures the in-memory response cache built by Cache and
// NewResponseCache. The zero value is valid; each field below falls back to a
// default when left zero.
//
// TTL is how long a cached response stays fresh; 0 defaults to 5s.
//
//	Example: TTL: 30 * time.Second.
//	Example: TTL: 5 * time.Minute.
//
// Methods lists the HTTP methods eligible for caching; empty defaults to {"GET"}.
//
//	Example: Methods: []string{"GET"}.
//	Example: Methods: []string{"GET", "HEAD"}.
//
// IgnoreQuery, when true, drops the query string from the cache key so that
// "/p?a=1" and "/p?a=2" share one entry; defaults to false (the query is keyed).
//
//	Example: IgnoreQuery: true.
//	Example: IgnoreQuery: false.
//
// MaxEntries caps the number of stored responses; 0 defaults to 90000. When the
// cache is full the oldest entries are evicted first.
//
//	Example: MaxEntries: 50000.
//
// MaxTotalBytes caps the memory used by all stored responses together; 0 defaults
// to 256 MiB. When it is exceeded the oldest entries are evicted first.
//
//	Example: MaxTotalBytes: 64 << 20.
//
// MaxBodyBytes is the largest response body that will be cached; 0 defaults to
// 1 MiB. Larger responses bypass the cache entirely.
//
//	Example: MaxBodyBytes: 4 << 20.
//
// Gzip, when true, pre-compresses cacheable text-like responses and serves the
// gzip copy to clients that send Accept-Encoding: gzip; defaults to false.
//
//	Example: Gzip: true.
//
// GzipMinBytes is the minimum body size pre-compressed when Gzip is set; 0
// defaults to 512.
//
//	Example: GzipMinBytes: 1024.
//
// GzipLevel is the gzip level used when Gzip is set; values outside 1–9 default
// to 2.
//
//	Example: GzipLevel: 9.
//
// SweepInterval is how often expired and overflow entries are reaped; 0 defaults
// to 15s.
//
//	Example: SweepInterval: 30 * time.Second.
//
// CacheableStatus decides which status codes may be cached; nil caches only 200.
//
//	Example: CacheableStatus: func(code int) bool { return code == 200 || code == 404 }.
type CacheConfig struct {
	TTL             time.Duration
	Methods         []string
	IgnoreQuery     bool
	MaxEntries      int
	MaxTotalBytes   int64
	MaxBodyBytes    int
	Gzip            bool
	GzipMinBytes    int
	GzipLevel       int
	Brotli          bool
	BrotliLevel     int
	SweepInterval   time.Duration
	CacheableStatus func(int) bool
	KeyFunc         func(*Request) (string, bool)
}

type cachedResponse struct {
	status      int
	headers     [][2]string
	contentType string
	body        []byte
	gzipBody    []byte
	brotliBody  []byte
	encodings   encodingSet
	addVary     bool
	expiresAtNs int64
	storedAtNs  int64
	cost        int64
	removed     atomic.Bool
}

const (
	defaultCacheTTL        = 5 * time.Second
	defaultCacheMaxEntries = 90_000
	defaultCacheMaxBytes   = 256 << 20
	cacheEvictHeadroom     = 10
	cachedResponseOverhead = int64(unsafe.Sizeof(cachedResponse{}) + unsafe.Sizeof(""))
)

func (ent *cachedResponse) memoryCost(key string) int64 {
	cost := cachedResponseOverhead + int64(len(key)+len(ent.contentType)+cap(ent.body)+cap(ent.gzipBody)+cap(ent.brotliBody))
	for i := range ent.headers {
		cost += cacheFieldOverhead + int64(len(ent.headers[i][0])+len(ent.headers[i][1]))
	}
	return cost
}

// ResponseCache is a concurrent in-memory HTTP response cache. Create one with
// NewResponseCache, or use the Cache middleware, and call Stop to release its
// background sweeper.
type ResponseCache struct {
	cfg      CacheConfig
	store    *alosmap.TypedMap[string, *cachedResponse]
	filling  *alosmap.TypedMap[string, struct{}]
	builds   atomic.Int64
	entries  atomic.Int64
	bytes    atomic.Int64
	evicting atomic.Bool
	methods  map[string]struct{}
	ttlNs    int64
	stop     chan struct{}
	stopOnce sync.Once
}

// Cache returns middleware that caches handler responses in memory according to
// cfg. It is the middleware form of NewResponseCache.
//
// Example: s.Router.Use(Cache(CacheConfig{TTL: time.Minute}))
// Example: s.Router.Use(Cache(CacheConfig{TTL: 5 * time.Minute, Gzip: true, Methods: []string{"GET", "HEAD"}}))
func Cache(cfg CacheConfig) MiddlewareFunc {
	rc := NewResponseCache(cfg)
	return func(next HandlerFunc) HandlerFunc {
		return func(req *Request, resp *Response) {
			rc.handle(next, req, resp)
		}
	}
}

// NewResponseCache builds a ResponseCache from cfg, applying defaults for any
// zero field (TTL 5s, Methods {"GET"}, MaxEntries 90000, MaxTotalBytes 256 MiB,
// MaxBodyBytes 1 MiB, GzipMinBytes 512, GzipLevel 2, SweepInterval 15s) and starting the background
// sweeper. Call Stop when done to end the sweeper goroutine.
//
// Example: rc := NewResponseCache(CacheConfig{})
// Example: rc := NewResponseCache(CacheConfig{TTL: 10 * time.Second, MaxEntries: 1000})
func NewResponseCache(cfg CacheConfig) *ResponseCache {
	if cfg.TTL <= 0 {
		cfg.TTL = defaultCacheTTL
	}
	if len(cfg.Methods) == 0 {
		cfg.Methods = []string{"GET"}
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = defaultCacheMaxEntries
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = defaultCacheMaxBytes
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 1 << 20
	}
	if cfg.GzipMinBytes <= 0 {
		cfg.GzipMinBytes = 512
	}
	if cfg.GzipLevel < 1 || cfg.GzipLevel > 9 {
		cfg.GzipLevel = defaultCompressLevel
	}
	cfg.BrotliLevel = normalizeBrotliLevel(cfg.BrotliLevel)
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = 15 * time.Second
	}
	methods := make(map[string]struct{}, len(cfg.Methods))
	for _, m := range cfg.Methods {
		methods[strings.ToUpper(m)] = struct{}{}
	}
	rc := &ResponseCache{
		cfg:     cfg,
		store:   alosmap.NewTyped[string, *cachedResponse]().Prealloc(128),
		filling: alosmap.NewTyped[string, struct{}](),
		methods: methods,
		ttlNs:   int64(cfg.TTL),
		stop:    make(chan struct{}),
	}
	go rc.sweepLoop()
	return rc
}

// Stop halts the background sweeper. It is safe to call multiple times.
func (rc *ResponseCache) Stop() {
	if rc == nil {
		return
	}
	rc.stopOnce.Do(func() { close(rc.stop) })
}

// Len returns the number of entries currently cached.
func (rc *ResponseCache) Len() int { return rc.store.Len() }

// Purge removes every cached entry.
func (rc *ResponseCache) Purge() {
	rc.store.Range(func(key string, ent *cachedResponse) bool {
		rc.remove(key, ent)
		return true
	})
}

func (rc *ResponseCache) remove(key string, ent *cachedResponse) {
	if rc.retire(ent) {
		rc.store.CompareAndDelete(key, ent)
	}
}

func (rc *ResponseCache) retire(ent *cachedResponse) bool {
	if !ent.removed.CompareAndSwap(false, true) {
		return false
	}
	rc.bytes.Add(-ent.cost)
	rc.entries.Add(-1)
	return true
}

func (rc *ResponseCache) full() bool {
	return rc.entries.Load() >= int64(rc.cfg.MaxEntries) || rc.bytes.Load() >= rc.cfg.MaxTotalBytes
}

func (rc *ResponseCache) requestEviction() {
	if !rc.evicting.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer recoverBackground()
		defer rc.evicting.Store(false)
		rc.evictExpired()
		rc.evictOldest()
	}()
}

func (rc *ResponseCache) handle(next HandlerFunc, req *Request, resp *Response) {
	if _, ok := rc.methods[req.Method]; !ok {
		next(req, resp)
		return
	}
	var keyBuf [cacheKeyStackSize]byte
	var key string
	if rc.cfg.KeyFunc != nil {
		custom, cacheable := rc.cfg.KeyFunc(req)
		if !cacheable {
			next(req, resp)
			return
		}
		key = custom
	} else {
		if len(req.Host) > cacheKeyMaxHostLen || carriesCredentials(req.Headers) {
			next(req, resp)
			return
		}
		key = UnsafeString(rc.appendKey(keyBuf[:0], req))
	}
	if ent, ok := rc.store.Load(key); ok {
		if turbo.UnixNano() <= ent.expiresAtNs {
			serveCached(resp, ent, ent.negotiate(req))
			return
		}
		rc.remove(key, ent)
	}
	next(req, resp)
	ent := rc.captureAndStore(key, req.Method, resp)
	if ent != nil && ent.encodings != 0 {
		serveCached(resp, ent, ent.negotiate(req))
	}
}

func (ent *cachedResponse) negotiate(req *Request) encodingType {
	if ent.encodings == 0 {
		return encodingNone
	}
	return negotiateEncoding(req.Header("accept-encoding"), ent.encodings)
}

func (rc *ResponseCache) captureAndStore(key, method string, resp *Response) *cachedResponse {
	if resp == nil || resp.IsStreamed() || resp.fileBody {
		return nil
	}
	status := resp.StatusCode
	if !rc.statusCacheable(status) {
		return nil
	}
	if !cacheableHeaders(resp.Headers) {
		return nil
	}
	body := resp.transmittedBodyBytes()
	if EqualFoldASCII(method, "HEAD") {
		body = resp.bodyBytesUnsafe()
	}
	if len(body) > rc.cfg.MaxBodyBytes {
		return nil
	}
	if rc.full() {
		rc.requestEviction()
		return nil
	}
	ownedKey := strings.Clone(key)
	compress := (rc.cfg.Gzip || rc.cfg.Brotli) && len(body) >= rc.cfg.GzipMinBytes && compressibleType(resp.ContentType)
	if compress {
		if _, busy := rc.filling.LoadOrStore(ownedKey, struct{}{}); busy {
			return nil
		}
		defer rc.filling.Delete(ownedKey)
		if cur, ok := rc.store.Load(ownedKey); ok && turbo.UnixNano() <= cur.expiresAtNs {
			return cur
		}
	}
	now := turbo.UnixNano()
	ent := &cachedResponse{
		status:      status,
		headers:     cloneHeaders(resp.Headers),
		contentType: strings.Clone(resp.ContentType),
		body:        cloneBytes(body),
		expiresAtNs: now + rc.ttlNs,
		storedAtNs:  now,
	}
	if compress {
		rc.builds.Add(1)
		if rc.cfg.Gzip {
			ent.gzipBody = compressOnce(body, encodingGzip, rc.cfg.GzipLevel)
		}
		if rc.cfg.Brotli {
			ent.brotliBody = compressOnce(body, encodingBrotli, rc.cfg.BrotliLevel)
		}
	}
	if ent.gzipBody != nil {
		ent.encodings |= offerGzip
	}
	if ent.brotliBody != nil {
		ent.encodings |= offerBrotli
	}
	ent.addVary = ent.encodings != 0 && !varyCoversAcceptEncoding(ent.headers)
	ent.cost = ent.memoryCost(ownedKey)
	rc.bytes.Add(ent.cost)
	rc.entries.Add(1)
	if previous, replaced := rc.store.Swap(ownedKey, ent); replaced {
		rc.retire(previous)
	}
	return ent
}

func (rc *ResponseCache) statusCacheable(status int) bool {
	if rc.cfg.CacheableStatus != nil {
		return rc.cfg.CacheableStatus(status)
	}
	return status == 200
}

func serveCached(resp *Response, ent *cachedResponse, enc encodingType) {
	resp.StatusCode = ent.status
	resp.Headers = append(resp.Headers[:0], ent.headers...)
	resp.ContentType = ent.contentType
	switch enc {
	case encodingGzip:
		resp.referenceBody(ent.gzipBody)
		resp.SetHeaderUnsafe("Content-Encoding", contentEncodingNames[enc])
	case encodingBrotli:
		resp.referenceBody(ent.brotliBody)
		resp.SetHeaderUnsafe("Content-Encoding", contentEncodingNames[enc])
	default:
		resp.referenceBody(ent.body)
	}
	if ent.addVary {
		resp.SetHeaderUnsafe("Vary", "Accept-Encoding")
	}
}

func carriesCredentials(headers [][2]string) bool {
	for i := range headers {
		name := headers[i][0]
		switch len(name) {
		case len("cookie"):
			if EqualFoldASCII(name, "cookie") {
				return true
			}
		case len("authorization"):
			if EqualFoldASCII(name, "authorization") {
				return true
			}
		}
	}
	return false
}

const (
	cacheKeyStackSize  = 256
	cacheKeyMaxHostLen = 255
)

func (rc *ResponseCache) appendKey(dst []byte, req *Request) []byte {
	dst = append(dst, req.Method...)
	dst = append(dst, ' ', byte(len(req.Host)))
	dst = append(dst, req.Host...)
	dst = append(dst, req.Path...)
	if !rc.cfg.IgnoreQuery && req.Query != "" {
		dst = append(dst, '?')
		dst = append(dst, req.Query...)
	}
	return dst
}

func (rc *ResponseCache) key(req *Request) string {
	var buf [cacheKeyStackSize]byte
	return string(rc.appendKey(buf[:0], req))
}

func (rc *ResponseCache) sweepLoop() {
	defer recoverBackground()
	ticker := turbo.NewTicker(rc.cfg.SweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-rc.stop:
			return
		case <-ticker.C:
			rc.evictExpired()
			if rc.full() {
				rc.evictOldest()
			}
		}
	}
}

func (rc *ResponseCache) evictExpired() {
	now := turbo.UnixNano()
	rc.store.Range(func(key string, ent *cachedResponse) bool {
		if now > ent.expiresAtNs {
			rc.remove(key, ent)
		}
		return true
	})
}

func (rc *ResponseCache) evictOldest() {
	keepEntries := rc.cfg.MaxEntries - max(rc.cfg.MaxEntries/cacheEvictHeadroom, 1)
	keepBytes := rc.cfg.MaxTotalBytes - rc.cfg.MaxTotalBytes/cacheEvictHeadroom
	type aged struct {
		key string
		ent *cachedResponse
	}
	victims := make([]aged, 0, rc.entries.Load())
	rc.store.Range(func(key string, ent *cachedResponse) bool {
		victims = append(victims, aged{key, ent})
		return true
	})
	slices.SortFunc(victims, func(a, b aged) int { return cmp.Compare(a.ent.storedAtNs, b.ent.storedAtNs) })
	for i, victim := range victims {
		if len(victims)-i <= keepEntries && rc.bytes.Load() <= keepBytes {
			return
		}
		rc.remove(victim.key, victim.ent)
	}
}

func cacheableHeaders(headers [][2]string) bool {
	for i := range headers {
		k := headers[i][0]
		if EqualFoldASCII(k, "set-cookie") || EqualFoldASCII(k, "content-encoding") {
			return false
		}
		if EqualFoldASCII(k, "vary") && !varyOnlyAcceptEncoding(headers[i][1]) {
			return false
		}
		if EqualFoldASCII(k, "cache-control") {
			v := strings.ToLower(headers[i][1])
			if strings.Contains(v, "no-store") || strings.Contains(v, "no-cache") || strings.Contains(v, "private") {
				return false
			}
		}
	}
	return true
}

func varyOnlyAcceptEncoding(vary string) bool {
	for field := range strings.SplitSeq(vary, ",") {
		field = strings.TrimSpace(field)
		if field != "" && !EqualFoldASCII(field, "accept-encoding") {
			return false
		}
	}
	return true
}

func compressibleType(ct string) bool {
	if ct == "" {
		return true
	}
	lc := strings.ToLower(ct)
	if strings.HasPrefix(lc, "text/") {
		return true
	}
	return strings.Contains(lc, "json") ||
		strings.Contains(lc, "javascript") ||
		strings.Contains(lc, "xml") ||
		strings.Contains(lc, "svg") ||
		strings.Contains(lc, "html") ||
		strings.Contains(lc, "css")
}

func cloneHeaders(h [][2]string) [][2]string {
	if len(h) == 0 {
		return nil
	}
	out := make([][2]string, len(h))
	for i := range h {
		out[i] = [2]string{strings.Clone(h[i][0]), strings.Clone(h[i][1])}
	}
	return out
}

func cloneBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
