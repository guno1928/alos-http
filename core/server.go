//go:build linux && amd64

package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/guno1928/alosmap"
	"github.com/guno1928/turbo"
)

var timeNow = time.Now

// Config controls every aspect of the ALOS server. Pass it to New; zero values use the defaults applied by New (see DefaultConfig).
//
// Addr is the HTTPS/HTTP listen address; defaults to ":8443".
//
//	Example: Addr: ":443" listens on the standard HTTPS port.
//	Example: Addr: "0.0.0.0:8443" listens on all interfaces.
//
// HTTPAddr is the listen address for the HTTP-to-HTTPS redirect (or plain HTTP routes); an empty value uses ":80" when Addr uses port 443 and otherwise disables the listener. Use "-" to disable it explicitly.
//
//	Example: HTTPAddr: ":80" enables the redirect listener.
//	Example: HTTPAddr: "-" disables it.
//
// ReadTimeout bounds how long a full request read may take; 0 applies a 30s default and a negative value disables it.
//
//	Example: ReadTimeout: 10 * time.Second.
//
// WriteTimeout bounds how long a response write may take; 0 applies a 30s default and a negative value disables it.
//
//	Example: WriteTimeout: 10 * time.Second.
//
// ReadHeaderTimeout bounds how long HTTP/1 clients may take to send a complete request header; 0 uses ReadTimeout and a negative value disables it.
//
//	Example: ReadHeaderTimeout: 5 * time.Second.
//
// IdleTimeout is how long an idle connection stays open; 0 applies a 120s default and a negative value disables it.
//
//	Example: IdleTimeout: 30 * time.Second.
//
// HandshakeTimeout is the deadline for the TLS handshake; 0 applies a 30s default and a negative value disables it.
//
//	Example: HandshakeTimeout: 5 * time.Second.
//
// MaxBodySize rejects request bodies larger than this many bytes; 0 applies a 4 MiB default, -1 disables the limit (unlimited).
//
//	Example: MaxBodySize: 10 << 20 caps bodies at 10 MiB.
//	Example: MaxBodySize: -1 allows unlimited bodies.
//
// MaxReadSize caps the per-connection read buffer in bytes; 0 applies a 2 MiB default cap, -1 disables the cap (unsafe).
// This limit is independent from MaxBodySize: applications that intentionally accept bodies larger
// than 2 MiB must opt in by setting both limits. Keeping the limits independent prevents a large body
// allowance from silently multiplying the memory available to every unauthenticated connection.
//
//	Example: MaxReadSize: 1 << 20.
//
// MaxWriteSize caps total response bytes per connection; 0 means unlimited. Oversized responses are replaced with 500.
//
//	Example: MaxWriteSize: 5 << 20.

// MaxInFlightBodyBytes caps aggregate request-body bytes buffered by multiplexed
// HTTP/2 and HTTP/3 streams. 0 applies a 64 MiB default; -1 disables the budget
// (unsafe on an Internet-facing server). Streams that would exceed it are reset.
//
//	Example: MaxInFlightBodyBytes: 32 << 20.
//
// MaxPendingWriteBytes caps the outbound bytes a single connection may buffer
// before the server applies backpressure (closing an over-buffered HTTP/1.1
// connection, sending GOAWAY on HTTP/2). 0 applies an 8 MiB default. Under many
// slow-draining connections total peak RAM is bounded by this value times the
// connection count, so lower it to cap backpressure memory on memory-constrained
// hosts serving large responses.
//
//	Example: MaxPendingWriteBytes: 2 << 20.
//
// MaxHeaderSize is the maximum header block in bytes; defaults to 8192.
//
//	Example: MaxHeaderSize: 16384.
//
// MaxHeaderCount is the maximum number of HTTP/1 header fields; 0 applies a default of 128.
//
//	Example: MaxHeaderCount: 64.
//
// MaxRequestsPerIP caps concurrent in-flight requests per client IP; 0 disables the per-IP limiter.
//
//	Example: MaxRequestsPerIP: 100.
//	Example: MaxRequestsPerIP: 0 disables per-IP limiting.
//
// MaxConnsPerIP caps how much of the server a single client IP may occupy concurrently. Without a
// trusted proxy it limits concurrent TCP connections, keyed by the socket peer IP and enforced at
// accept. When ProxyMode (or TrustedProxies) is active the TCP connections belong to the proxy and
// are pooled across clients, so the limit instead caps concurrent in-flight requests keyed by the
// real client IP taken from X-Forwarded-For / X-Real-IP; each request frees its slot when it
// completes, and a long-lived handler such as a WebSocket holds one slot while it runs.
// MaxRequestsPerIP takes precedence over this value behind a trusted proxy. 0 applies a default of
// 20; a negative value disables the limit. Excess is refused with 429.
//
//	Example: MaxConnsPerIP: 20.
//	Example: MaxConnsPerIP: -1 disables the per-IP limit.
//
// MaxConcurrentReqs is a server-wide concurrency cap; 0 means unlimited. Excess requests get 503.
//
//	Example: MaxConcurrentReqs: 10000.

// MaxConns caps all active TCP and QUIC connections owned by the server. 0
// applies an 8192-connection default; -1 explicitly disables the cap.
//
//	Example: MaxConns: 4096.
//
// H2MaxConcurrentStreams is the maximum number of concurrently active streams on one HTTP/2 connection; 0 uses the protocol default.
//
// H2InitialWindowSize is the HTTP/2 per-stream receive window advertised to clients; 0 uses the protocol default.
//
// H2MaxFrameSize is the largest HTTP/2 frame accepted from clients; 0 uses the protocol default.
//
// H2HeaderTableSize is the HPACK dynamic table size advertised to HTTP/2 clients; 0 uses the 4096-byte protocol default.
//
// QUICMaxData is the HTTP/3 connection receive window; 0 uses the protocol default.
//
// QUICMaxStreamData is the HTTP/3 per-stream receive window; 0 uses the protocol default.
//
// QUICMaxUDPPayload is the largest QUIC UDP payload the server will use after peer negotiation; 0 uses the safe protocol default.
//
// TLSCertFile and TLSKeyFile point to a PEM certificate chain/key pair used when Certs and ACME are unset.
// Both must be set together; a missing, invalid, or expired pair fails start-up and the files are never rewritten.
// When both are empty, a self-signed localhost certificate is loaded from or generated into .alos-cert.pem/.alos-key.pem.
//
//	Example: TLSCertFile: "cert.pem", TLSKeyFile: "key.pem".
//	Example: TLSCertFile: "", TLSKeyFile: "" uses a self-signed localhost certificate.
//
// Certs lists per-domain certificate configs (manual, self-signed, or ACME).
//
//	Example: Certs: []CertConfig{{Domain: "example.com", Source: CertManual, CertFile: "c.pem", KeyFile: "k.pem"}}.
//
// DefaultDomain selects which loaded certificate to use when SNI does not match.
//
//	Example: DefaultDomain: "example.com".
//
// ACME enables automatic Let's Encrypt certificates.
//
//	Example: ACME: &ACMEConfig{Email: "admin@example.com", Domains: []string{"example.com"}}.
//	Example: ACME: nil disables ACME.
//
// WorkerCount tunes Go runtime parallelism (GOMAXPROCS) and internal pool
// sizing; 0 auto-sizes from GOMAXPROCS. On the epoll backend the number of
// SO_REUSEPORT listeners and their event-loop workers is set by Listeners, not
// this field.
//
//	Example: WorkerCount: 8.
//	Example: WorkerCount: 0 auto-sizes.
//
// ConnBandwidth rate-limits each connection.
//
//	Example: ConnBandwidth: BandwidthConfig{MaxUploadRate: 100, MaxDownloadRate: 200} (Mbps).
//
// GlobalBandwidth rate-limits all connections in aggregate.
//
//	Example: GlobalBandwidth: BandwidthConfig{MaxDownloadRate: 1000} (Mbps).
//
// Listeners is the number of SO_REUSEPORT epoll listeners. On the epoll
// backend each listener runs its own event-loop worker goroutine (not pinned
// to a fixed core; the OS scheduler spreads them across all cores), and the
// same count applies to HTTP, TLS, and HTTP/3. 0 defaults to the number of
// CPU threads (GOMAXPROCS), so all cores are used out of the box; raise it to
// add more accept parallelism.
//
//	Example: Listeners: 16.
//	Example: Listeners: 0 uses one event-loop per CPU thread.
//
// MinPrealloc is the number of connection objects kept preallocated (and
// page-faulted) and ready to accept traffic instantly across all epoll
// workers; the minimum is 1024. The pool prewarms this many, grows on
// demand in PreallocBatch-sized steps, and shrinks fully-idle batches under
// low load but never below the floor. This is the knob for "keep N
// connections ready"; it does NOT bound memory under load — use MaxConns
// for that.
//
//	Example: MinPrealloc: 20000 keeps 20000 connections ready to go.
//	Example: MinPrealloc: 0 uses the 1024 minimum.
//
// PreallocBatch is the number of slots added (or reclaimed) per pool growth step
// — the slab size. 0 defaults to 128.
//
//	Example: PreallocBatch: 256.
//	Example: PreallocBatch: 0 uses the default of 128.
//
// ServerName is the value sent in the Server header; defaults to "ALOS".
//
//	Example: ServerName: "my-api".
//
// TrustedProxies lists peer IPs/CIDRs whose X-Forwarded-For / X-Real-IP headers are trusted; ignored when ProxyMode is true.
//
//	Example: TrustedProxies: []string{"10.0.0.0/8", "192.168.1.1"}.
//
// EnableCompress turns on automatic brotli/gzip/deflate response compression.
//
//	Example: EnableCompress: true.
//
// CompressLevel is the compression level 1–9 used when EnableCompress is set; defaults to 2.
//
//	Example: CompressLevel: 9.
//
// CompressMinSize is the minimum body size in bytes to compress; defaults to 256.
//
//	Example: CompressMinSize: 1024.
//
// Debug enables verbose internal logging.
//
//	Example: Debug: true.
//
// LogRequests logs one line for every HTTP/1 and HTTP/2 request before its handler runs; defaults to false. It costs most of the server's throughput.
//
//	Example: LogRequests: true.
//
// ShutdownTimeout bounds graceful shutdown when the caller's context has no deadline; 0 applies a 30s default and a negative value leaves the caller's context as the only bound.
//
//	Example: ShutdownTimeout: 10 * time.Second.
//
// PlainHTTP serves plain HTTP/1.1 on Addr with no TLS.
//
//	Example: PlainHTTP: true.
//
// DisableHTTP2 disables HTTP/2 over TLS and plain-text prior knowledge. HTTP/3 is unaffected.
//
//	Example: DisableHTTP2: true.
//
// ProxyMode trusts forwarding headers from all peers and rewrites RemoteAddr to the real client IP; only enable behind a trusted reverse proxy. When true, TrustedProxies is ignored.
//
//	Example: ProxyMode: true.
//
// Handlers run on the event-loop thread by default (HTTP/1.1 and HTTP/2 on
// the epoll backend), which removes the goroutine hand-off and wake-up from
// every request. A handler that keeps the loop for more than about 2ms (sleep,
// database call, slow upstream) has the loop handed to a fresh goroutine so
// the other connections keep being served, and its route moves to goroutine
// dispatch until it proves fast again. Handlers that stream, hijack or upgrade
// the connection leave the loop the moment they do so. Requests with streamed
// bodies, and every request on a server with a reverse proxy or HTTP routes
// configured, use goroutine dispatch.
//
// InlineHandlers additionally buffers request bodies that StreamBodyAbove
// would otherwise stream, so those requests run on the loop as well.
//
//	Example: InlineHandlers: true.
//
// DisableInlineHandlers hands every request to a goroutine instead, except on
// routes marked with Route.Inline. InlineHandlers takes precedence.
//
//	Example: DisableInlineHandlers: true.
//
// GCHeadroomBytes is how much garbage may build up before a collection while the
// server is busy; 0 uses 32 MiB, at most 1/8 of the container's memory limit, and a
// negative value leaves the garbage collector alone. It is given back once traffic
// stops, and is never used when GOGC or GOMEMLIMIT is set.
//
//	Example: GCHeadroomBytes: 16 << 20.
//
// WebSocketOriginMode controls Origin validation for WebSocket upgrades; defaults to WSOriginSameOrigin.
//
//	Example: WebSocketOriginMode: WSOriginAllowlist.
//
// WebSocketAllowedOrigins lists origins accepted when WebSocketOriginMode is WSOriginAllowlist.
//
//	Example: WebSocketAllowedOrigins: []string{"https://example.com"}.
//
// WSReadTimeout is the WebSocket idle read timeout; 0 uses 120s and a negative value disables it.
//
// WSWriteTimeout is the WebSocket frame write timeout; 0 uses 30s and a negative value disables it.
type Config struct {
	Addr              string
	HTTPAddr          string
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	HandshakeTimeout  time.Duration

	MaxBodySize          int64
	StreamBodyAbove      int64
	MaxReadSize          int64
	MaxWriteSize         int64
	MaxInFlightBodyBytes int64
	MaxPendingWriteBytes int64
	MaxHeaderSize        int
	MaxHeaderCount       int
	MaxRequestsPerIP     int64
	MaxConnsPerIP        int64
	MaxConcurrentReqs    int64
	MaxConns             int64

	H2MaxConcurrentStreams uint32
	H2InitialWindowSize    uint32
	H2MaxFrameSize         uint32
	H2HeaderTableSize      uint32

	QUICMaxData           int64
	QUICMaxStreamData     int64
	QUICMaxUDPPayload     int
	QUICStatelessResetKey []byte
	DisableAltSvc         bool

	TLSCertFile            string
	TLSKeyFile             string
	Certs                  []CertConfig
	DefaultDomain          string
	TLSPreferPostQuantum   bool
	SessionTicketsDisabled bool
	TLSClientAuth          ClientAuthType
	TLSClientCAs           *x509.CertPool
	DisableOCSPStapling    bool
	JA4Fingerprint         bool
	Logger                 *slog.Logger
	OnPanic                func(req *Request, recovered any, stack []byte)
	AcceptFilter           func(ip netip.Addr) bool
	SessionTicketLifetime  time.Duration
	ACME                   *ACMEConfig
	WorkerCount            int

	ConnBandwidth   BandwidthConfig
	GlobalBandwidth BandwidthConfig
	Listeners       int
	MinPrealloc     int
	PreallocBatch   int

	ServerName          string
	TrustedProxies      []string
	EnableCompress      bool
	CompressLevel       int
	CompressMinSize     int
	CompressBrotliLevel int

	Debug           bool
	LogRequests     bool
	ShutdownTimeout time.Duration
	PlainHTTP       bool
	DisableHTTP2    bool
	ProxyMode       bool
	InlineHandlers  bool

	DisableInlineHandlers bool

	WSReadTimeout           time.Duration
	WSWriteTimeout          time.Duration
	WebSocketOriginMode     WSOriginMode
	WebSocketAllowedOrigins []string
	GCHeadroomBytes         int64
}

const minPreallocFloor = 1_024

// DefaultConfig returns a Config with sensible defaults: it listens on ":8443" with a 120s idle timeout, 30s handshake and shutdown timeouts, an 8 KiB header limit, and gzip level 2.
func DefaultConfig() Config {
	return Config{
		Addr:                 ":8443",
		MinPrealloc:          minPreallocFloor,
		ReadTimeout:          30 * time.Second,
		WriteTimeout:         30 * time.Second,
		IdleTimeout:          120 * time.Second,
		HandshakeTimeout:     30 * time.Second,
		MaxBodySize:          4 << 20,
		MaxReadSize:          0,
		MaxWriteSize:         0,
		MaxInFlightBodyBytes: 64 << 20,
		MaxHeaderSize:        8192,
		MaxConcurrentReqs:    0,
		MaxConns:             8192,
		ServerName:           "ALOS",
		CompressLevel:        defaultCompressLevel,
		CompressMinSize:      256,
		CompressBrotliLevel:  defaultBrotliLevel,
		WorkerCount:          0,
		Listeners:            0,
		Debug:                false,
		ShutdownTimeout:      30 * time.Second,
	}
}

func defaultDuration(value, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}
	return value
}

func defaultUint32(value, fallback uint32) uint32 {
	if value == 0 {
		return fallback
	}
	return value
}

const readCapUnlimited = 1 << 40

func resolveReadCap(v int64) int {
	switch {
	case v < 0:
		return readCapUnlimited
	case v == 0:
		return 2 << 20
	default:
		return int(v)
	}
}

func (s *Server) effectiveReadCap() int {
	return resolveReadCap(s.config.MaxReadSize)
}

func (s *Server) requestBodyTooLarge(n int) bool {
	if n < 0 {
		return true
	}
	if s.limits.Load().bodyTooLarge(int64(n)) {
		return true
	}
	readCap := s.effectiveReadCap()
	return readCap > 0 && readCap != readCapUnlimited && n > readCap
}

func (s *Server) h2MaxStreams() uint32 {
	return defaultUint32(s.config.H2MaxConcurrentStreams, H2MaxConcurrentStream)
}

func (s *Server) h2InitialWindow() uint32 {
	value := defaultUint32(s.config.H2InitialWindowSize, H2StreamWindowSize)
	if value > 1<<31-1 {
		return 1<<31 - 1
	}
	return value
}

func (s *Server) h2MaxFrameSize() uint32 {
	value := defaultUint32(s.config.H2MaxFrameSize, H2DefaultMaxFrameSize)
	if value < H2DefaultMaxFrameSize || value > H2MaxFrameSize {
		return H2DefaultMaxFrameSize
	}
	return value
}

func (s *Server) h2HeaderTableSize() uint32 {
	return defaultUint32(s.config.H2HeaderTableSize, H2HeaderTableSize)
}

func optionalDuration(value, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	if value < 0 {
		return 0
	}
	return value
}

func (s *Server) readHeaderTimeout() time.Duration {
	return s.limits.Load().headerTimeout()
}

func respServerName(resp *Response) string {
	if resp != nil && resp.lazyReq != nil && resp.lazyReq.server != nil {
		return resp.lazyReq.server.config.ServerName
	}
	return "ALOS"
}

var (
	connKeepAliveTail = append(append([]byte(nil), connKeepAlive...), '\r', '\n')
	connCloseTail     = append(append([]byte(nil), connClose...), '\r', '\n')
)

func serverConnHeadTail(resp *Response, keepAlive bool) []byte {
	if resp != nil && resp.lazyReq != nil && resp.lazyReq.server != nil {
		if s := resp.lazyReq.server; s.srvKeepAliveTail != nil {
			if keepAlive {
				return s.srvKeepAliveTail
			}
			return s.srvCloseTail
		}
	}
	if keepAlive {
		return connKeepAliveTail
	}
	return connCloseTail
}

func serverConnHeaders(resp *Response) (keepAlive, closeHdr []byte) {
	if resp != nil && resp.lazyReq != nil && resp.lazyReq.server != nil {
		s := resp.lazyReq.server
		if s.srvKeepAlive != nil {
			return s.srvKeepAlive, s.srvClose
		}
	}
	return connKeepAlive, connClose
}

const (
	perIPSweepInterval = 60 * time.Second
	ipCounterDead      = -1 << 62
)

type perIPLimiter struct {
	m    *alosmap.TypedMap[string, *ipReqCounter]
	done chan struct{}
}

type perIPRequestLimiter = perIPLimiter

type perIPConnLimiter = perIPLimiter

func newPerIPRequestLimiter() *perIPLimiter { return newPerIPLimiter(256) }

func newPerIPConnLimiter() *perIPLimiter { return newPerIPLimiter(128) }

func newPerIPLimiter(prealloc int) *perIPLimiter {
	l := &perIPLimiter{
		m:    alosmap.NewTyped[string, *ipReqCounter]().Prealloc(prealloc),
		done: make(chan struct{}),
	}
	go l.sweepLoop()
	return l
}

func (l *perIPLimiter) sweepLoop() {
	ticker := time.NewTicker(perIPSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.sweep()
		case <-l.done:
			return
		}
	}
}

func (l *perIPLimiter) sweep() {
	defer func() {
		if r := recover(); r != nil {
			Dbg("[iplimiter sweep] recovered panic: %v", r)
		}
	}()
	l.m.Range(func(key string, c *ipReqCounter) bool {
		if c.n.CompareAndSwap(0, ipCounterDead) {
			l.m.CompareAndDelete(key, c)
		}
		return true
	})
}

func (l *perIPLimiter) Stop() {
	if l == nil {
		return
	}
	select {
	case <-l.done:
	default:
		close(l.done)
	}
}

func (l *perIPLimiter) acquire(ip string, limit int64) bool {
	_, ok := l.hold(ip, limit)
	return ok
}

func (l *perIPLimiter) hold(ip string, limit int64) (*ipReqCounter, bool) {
	if l == nil || ip == "" || limit <= 0 {
		return nil, true
	}
	ip = rateLimitKeyForIP(ip)
	for {
		c, ok := l.m.Load(ip)
		if !ok {
			c, _ = l.m.LoadOrStore(strings.Clone(ip), &ipReqCounter{})
		}
		for {
			cur := c.n.Load()
			if cur < 0 {
				l.m.CompareAndDelete(ip, c)
				break
			}
			if cur >= limit {
				return nil, false
			}
			if c.n.CompareAndSwap(cur, cur+1) {
				return c, true
			}
		}
	}
}

func (c *ipReqCounter) release() {
	if c.n.Add(-1) < 0 {
		c.n.Add(1)
	}
}

func (l *perIPLimiter) release(ip string) {
	if l == nil || ip == "" {
		return
	}
	ip = rateLimitKeyForIP(ip)
	if c, ok := l.m.Load(ip); ok {
		c.release()
	}
}

// Server is the main entry point. Create one with New, register routes on its Router, then call ListenAndServeTLS (or ListenAndServe). It manages its own TLS 1.3/1.2 stack, optional HTTP/2 and HTTP/3, connection pooling, reverse proxy, CORS, rate limiting, and ACME. All exported methods are safe for concurrent use.
//
// Router holds the route table; register handlers on it.
//
//	Example: s.Router.GET("/", handler)
//
// CORS is the active CORS engine, or nil until SetCORS is called.
// RateLimit is the active rate-limit engine, or nil until a rate-limit rule or callback is set.
type Server struct {
	debug       atomic.Bool
	logRequests atomic.Bool

	config            Config
	caps              Capabilities
	capsLogOnce       sync.Once
	Router            *Router
	CORS              *CORSEngine
	RateLimit         *RateLimitEngine
	certStore         *CertStore
	fallbackTLS       atomic.Pointer[tls.Config]
	proxy             atomic.Pointer[ProxyEngine]
	h2Memory          h2MemoryUse
	httpRouter        atomic.Pointer[HTTPRouter]
	corsEngine        atomic.Pointer[CORSEngine]
	rateLimitEngine   atomic.Pointer[RateLimitEngine]
	runtimeSetupMu    sync.Mutex
	acme              atomic.Pointer[acmeIntegration]
	quicTimers        quicTimerHub
	quicResets        *quicStatelessResetter
	quicTokens        *quicTokenCodec
	tickets           *ticketCodec
	clientAuthByHost  map[string]clientAuthOverride
	listeners         []net.Listener
	done              chan struct{}
	tlsRuntimeOnce    sync.Once
	routerInitOnce    sync.Once
	certInitOnce      sync.Once
	certInitErr       error
	x25519Pool        *x25519KeyPool
	activeConns       atomic.Int64
	connLimitLoggedAt atomic.Int64
	shuttingDown      atomic.Bool
	drainDone         chan struct{}
	drainOnce         sync.Once
	shutdownOnce      sync.Once
	wakersMu          sync.Mutex
	wakers            map[shutdownWaker]struct{}
	inlineWatch       inlineWatchdog
	bodyAdmissionWait int64
	inlineReadGate    int
	connBandwidthOn   bool
	globalLimiter     *GlobalLimiter
	_                 [CacheLineSize]byte
	activeReqs        atomic.Int64
	inFlightBodyBytes atomic.Int64
	admittedBodyBytes atomic.Int64
	lastBodyRelease   atomic.Int64
	_                 [CacheLineSize - 8]byte
	fastDispatch      atomic.Bool
	plainRootFast     atomic.Pointer[plainRootFastResponse]
	h2RootFast        atomic.Pointer[h2RootFastResponse]
	rootFastMu        sync.Mutex
	altSvc            atomic.Pointer[altSvcHeader]
	trustedProxies    trustedProxyMatcher
	perIPLimiter      *perIPRequestLimiter
	perIPConnLimiter  atomic.Pointer[perIPConnLimiter]
	limits            atomic.Pointer[Limits]
	limitsGen         atomic.Uint64
	trackedConnMu     sync.Mutex
	trackedConns      map[*trackedHandoffConn]struct{}
	trackedByPeer     map[netip.Addr][]*trackedHandoffConn
	hookMu            sync.Mutex
	onRequestHooks    atomic.Pointer[[]func(*Request, *Response) bool]
	onResponseHooks   atomic.Pointer[[]func(*Request, *Response)]
	srvKeepAlive      []byte
	srvClose          []byte
	srvKeepAliveTail  []byte
	srvCloseTail      []byte
}

type trackedHandoffConn struct {
	net.Conn
	server       *Server
	ipKey        string
	ipFromInFlig bool
	peer         netip.Addr
	closeOnce    sync.Once
	onClose      func()
}

type ipReqCounter struct {
	n atomic.Int64
	_ [CacheLineSize - 8]byte
}

type plainRootFastResponse struct {
	getKeepAlive     []byte
	getClose         []byte
	getKeepAliveTLS  []byte
	getCloseTLS      []byte
	handlerAltSvc    bool
	tlsKeepAlive     []byte
	tlsClose         []byte
	maxHeaderCount   int
	uncountedHeadLen int
}

type h2RootFastResponse struct {
	headerPayload []byte
	body          []byte
	framed        []byte
	dataFrameOff  int
	tlsInner      []byte
	headerIDOff   int
	dataIDOff     int
	handlerAltSvc bool
	withAltSvc    *h2RootFastResponse
}

// New creates a Server from the given Config, applying defaults to zero-valued fields; called with no arguments it uses DefaultConfig. The returned server is ready for route registration.
//
// Example: s := New()
// Example: s := New(Config{Addr: ":443", Listeners: 4})
// Example: s := New(Config{Addr: ":80", PlainHTTP: true})
func New(configs ...Config) *Server {
	var cfg Config
	if len(configs) > 0 {
		cfg = configs[0]
	} else {
		cfg = DefaultConfig()
	}
	if cfg.Addr == "" {
		cfg.Addr = ":8443"
	}
	limits := limitsFromConfig(&cfg).withDefaults()
	limits.writeTo(&cfg)
	if cfg.ShutdownTimeout == 0 {
		cfg.ShutdownTimeout = 30 * time.Second
	}
	if cfg.MaxInFlightBodyBytes == 0 {
		cfg.MaxInFlightBodyBytes = 64 << 20
	}
	if cfg.SessionTicketLifetime <= 0 {
		cfg.SessionTicketLifetime = defaultTicketLifetime
	}
	cfg.ServerName = sanitizeHeaderValue(cfg.ServerName)
	if cfg.ServerName == "" {
		cfg.ServerName = "ALOS"
	}
	if cfg.CompressLevel == 0 {
		cfg.CompressLevel = defaultCompressLevel
	}
	if cfg.CompressMinSize == 0 {
		cfg.CompressMinSize = 256
	}
	cfg.CompressBrotliLevel = normalizeBrotliLevel(cfg.CompressBrotliLevel)
	if cfg.WorkerCount <= 0 {
		cfg.WorkerCount = autoWorkerCount()
	}
	if cfg.Listeners <= 0 {
		cfg.Listeners = autoListenerCount()
	}
	if cfg.MinPrealloc < minPreallocFloor {
		cfg.MinPrealloc = minPreallocFloor
	}
	if cfg.MaxConns > 0 && int64(cfg.MinPrealloc) > cfg.MaxConns {
		cfg.MinPrealloc = int(cfg.MaxConns)
	}

	useLogger(cfg.Logger)
	s := &Server{
		config:     cfg,
		caps:       DetectCapabilities(),
		Router:     NewRouter(),
		certStore:  NewCertStore(),
		done:       make(chan struct{}),
		drainDone:  make(chan struct{}),
		quicResets: newQUICStatelessResetter(cfg.QUICStatelessResetKey),
		quicTokens: newQUICTokenCodec(nil),
	}
	if !cfg.SessionTicketsDisabled {
		s.tickets = newTicketCodec(cfg.SessionTicketLifetime, nil)
	}
	s.clientAuthByHost = clientAuthOverrides(cfg.Certs)
	if !cfg.DisableOCSPStapling {
		s.certStore.onAdd = newOCSPStapler(s.certStore, s.done).track
	}
	s.Router.server = s
	if cfg.ServerName == "ALOS" {
		s.srvKeepAlive = connKeepAlive
		s.srvClose = connClose
	} else {
		s.srvKeepAlive = []byte("Connection: keep-alive\r\nServer: " + cfg.ServerName + "\r\n")
		s.srvClose = []byte("Connection: close\r\nServer: " + cfg.ServerName + "\r\n")
	}
	s.srvKeepAliveTail = append(append([]byte(nil), s.srvKeepAlive...), '\r', '\n')
	s.srvCloseTail = append(append([]byte(nil), s.srvClose...), '\r', '\n')
	if cfg.ProxyMode {
		s.trustedProxies = newTrustedProxyMatcher(nil, true)
	} else if len(cfg.TrustedProxies) > 0 {
		s.trustedProxies = newTrustedProxyMatcher(cfg.TrustedProxies, false)
	}
	if cfg.MaxRequestsPerIP > 0 {
		s.perIPLimiter = newPerIPRequestLimiter()
	}
	s.limits.Store(&limits)
	if limits.MaxConnsPerIP > 0 {
		if s.trustedProxies.active && s.perIPLimiter == nil {
			s.perIPLimiter = newPerIPRequestLimiter()
		}
		s.perIPConnLimiter.Store(newPerIPConnLimiter())
	}

	s.debug.Store(cfg.Debug)
	s.logRequests.Store(cfg.LogRequests)
	SetDebugFlag(cfg.Debug)

	s.connBandwidthOn = cfg.ConnBandwidth.MaxUploadRate > 0 || cfg.ConnBandwidth.MaxDownloadRate > 0
	if cfg.GlobalBandwidth.MaxUploadRate > 0 || cfg.GlobalBandwidth.MaxDownloadRate > 0 {
		s.globalLimiter = NewGlobalLimiter(cfg.GlobalBandwidth)
	}

	return s
}

const autoWorkerCap = 128

func autoWorkerCount() int {
	n := runtime.GOMAXPROCS(0)
	if n < 1 {
		n = 1
	}
	if n > autoWorkerCap {
		n = autoWorkerCap
	}
	return n
}

func autoListenerCount() int {
	return autoWorkerCount()
}

// NewServer creates a Server listening on addr with otherwise-default configuration; it is shorthand for New(Config{Addr: addr}).
//
// Example: s := NewServer(":443")
// Example: s := NewServer("0.0.0.0:8443")
func NewServer(addr string) *Server {
	return New(Config{Addr: addr})
}

func (s *Server) ensureTLSRuntime() {
	s.tlsRuntimeOnce.Do(func() {
		s.x25519Pool = newX25519KeyPool(x25519KeyPoolSize(s.config))
	})
}

func (s *Server) http2Enabled() bool {
	return !s.config.DisableHTTP2
}

func (s *Server) tlsNextProtos() []string {
	if s.http2Enabled() {
		return []string{"h2", "http/1.1"}
	}
	return []string{"http/1.1"}
}

func (s *Server) negotiateALPN(clientProtos []string) string {
	return NegotiateALPN(clientProtos, s.http2Enabled())
}

// SetDebug toggles verbose internal logging at runtime.
//
// Example: s.SetDebug(true)
// Example: s.SetDebug(false)
func (s *Server) SetDebug(on bool) {
	s.debug.Store(on)
	SetDebugFlag(on)
}

// SetLogRequests toggles per-request logging at runtime.
//
// Example: s.SetLogRequests(false)
// Example: s.SetLogRequests(true)
func (s *Server) SetLogRequests(on bool) {
	s.logRequests.Store(on)
}

// IsDebug reports whether verbose internal logging is enabled.
func (s *Server) IsDebug() bool {
	return s.debug.Load()
}

func (s *Server) ensureRouterInit() {
	s.routerInitOnce.Do(func() {
		s.adoptAssignedEngines()
		s.Router.Build()
		s.computeFastDispatch()
	})
}

func (s *Server) ensureStartInit() error {
	s.certInitOnce.Do(func() {
		if err := s.loadCerts(); err != nil {
			s.certInitErr = err
			return
		}
		s.rebuildFallbackTLSConfig()
	})
	if s.certInitErr != nil {
		return s.certInitErr
	}
	s.ensureRouterInit()
	return nil
}

// ListenAndServeTLS starts the HTTPS server using ALOS's built-in TLS 1.3/1.2 stack, or delegates to plain HTTP when Config.PlainHTTP is true. It loads certificates (self-signed, manual PEM, or ACME), opens the configured number of SO_REUSEPORT listeners, optionally advertises HTTP/2 (subject to Config.DisableHTTP2), starts the HTTP-to-HTTPS redirect listener, and blocks until Shutdown is called or an unrecoverable error occurs.
//
// Example: log.Fatal(s.ListenAndServeTLS())
func (s *Server) ListenAndServeTLS() error {
	if s.config.PlainHTTP {
		return s.ListenAndServe()
	}
	s.logCapabilities()
	workers := s.config.WorkerCount
	if workers < 1 {
		workers = autoWorkerCount()
	}
	prevProcs := runtime.GOMAXPROCS(workers)
	defer runtime.GOMAXPROCS(prevProcs)
	maybeRaiseProcessFileLimit()
	if err := s.ensureStartInit(); err != nil {
		return err
	}

	listenerFDs, err := s.openEpollListeners(s.config.Addr, epollReserve)
	if err != nil {
		return err
	}

	certs := s.certStore.ListCerts()
	for _, ci := range certs {
		label := "self-signed"
		switch ci.Source {
		case CertManual:
			label = "manual"
		case CertACME:
			label = "acme"
		}
		s.logger().Info("certificate loaded", "domain", ci.Domain, "source", label)
	}
	if len(certs) == 0 {
		s.logger().Warn("no TLS certificates are loaded; HTTPS handshakes will fail until a certificate becomes available")
	}
	if err := s.startHTTPRedirect(); err != nil {
		closeEpollListeners(listenerFDs)
		return err
	}
	s.primeTLSCertificates()

	if ai := s.acme.Load(); ai != nil {
		ai.Start()
	}
	s.ensureTLSRuntime()
	if s.doneClosed() {
		closeEpollListeners(listenerFDs)
		return nil
	}
	errCh, err := s.startEpollWorkers(listenerFDs, true)
	if err != nil {
		return errors.Join(err, s.Shutdown(context.Background()))
	}
	protocols := "HTTP/1.1 + HTTP/2"
	if !s.http2Enabled() {
		protocols = "HTTP/1.1"
	}
	s.logger().Info("HTTPS listening", "addr", s.config.Addr, "listeners", len(listenerFDs), "protocols", protocols)
	s.logger().Info("epoll TLS workers active", "listeners", s.config.Listeners)
	return <-errCh
}

// Capabilities reports the runtime capabilities detected at startup, such as
// CPU AES-NI support, kernel TLS (kTLS) availability, and NIC offload.
func (s *Server) Capabilities() Capabilities { return s.caps }

func (s *Server) logCapabilities() {
	s.capsLogOnce.Do(func() {
		c := s.caps
		s.logger().Info("capabilities", "os", c.OS, "arch", c.Arch, "cpu", c.NumCPU, "gomaxprocs", c.GOMAXPROCS, "workers", s.config.WorkerCount,
			"aes_ni", c.CPUHasAES, "ktls_ulp", c.KTLSAvailable, "nic", c.NICIface, "ktls_hw_offload", c.NICOffloadTX, "use_ktls", c.UseKTLS())
	})
}

// ListenAndServe starts a plain HTTP/1.1 server, plus HTTP/2 prior knowledge unless Config.DisableHTTP2 is set, with no TLS. Use it when Config.PlainHTTP is true or TLS is terminated upstream; it blocks until Shutdown is called or an unrecoverable error occurs.
//
// Example: log.Fatal(s.ListenAndServe())
func (s *Server) ListenAndServe() error {
	s.logCapabilities()
	workers := s.config.WorkerCount
	if workers < 1 {
		workers = runtime.GOMAXPROCS(0) + runtime.GOMAXPROCS(0)/2
	}
	if workers < 1 {
		workers = 1
	}
	prevProcs := runtime.GOMAXPROCS(workers)
	defer runtime.GOMAXPROCS(prevProcs)
	maybeRaiseProcessFileLimit()
	s.ensureRouterInit()

	addr := s.config.Addr
	if addr == "" {
		addr = ":80"
	}

	protocols := "HTTP/1.1 + HTTP/2 prior knowledge"
	if !s.http2Enabled() {
		protocols = "HTTP/1.1"
	}
	s.logger().Info("HTTP listening", "addr", addr, "listeners", s.config.Listeners, "protocols", protocols)
	return s.ListenAndServeEpollH2(addr)
}

func (s *Server) tryTrackConn() bool {
	if s.shuttingDown.Load() {
		return false
	}
	n := s.activeConns.Add(1)
	if s.shuttingDown.Load() {
		s.releaseTrackedConn()
		return false
	}
	if limit := s.limits.Load().MaxConns; limit > 0 && n > limit {
		s.releaseTrackedConn()
		return false
	}
	return true
}

func (s *Server) releaseTrackedConn() {
	if s.activeConns.Add(-1) <= 0 && s.shuttingDown.Load() {
		s.drainOnce.Do(func() { close(s.drainDone) })
	}
}

func (s *Server) trackHandoffConn(conn net.Conn, ipKey string, fromInFlight bool, onClose func()) *trackedHandoffConn {
	if conn == nil {
		return nil
	}
	if !s.tryTrackConn() {
		_ = conn.Close()
		return nil
	}
	tc := &trackedHandoffConn{Conn: conn, server: s, ipKey: ipKey, ipFromInFlig: fromInFlight, onClose: onClose, peer: netAddrIP(conn.RemoteAddr())}
	s.trackedConnMu.Lock()
	if s.trackedConns == nil {
		s.trackedConns = make(map[*trackedHandoffConn]struct{})
		s.trackedByPeer = make(map[netip.Addr][]*trackedHandoffConn)
	}
	s.trackedConns[tc] = struct{}{}
	s.trackedByPeer[tc.peer] = append(s.trackedByPeer[tc.peer], tc)
	s.trackedConnMu.Unlock()
	Stats.ActiveConns.Add(1)
	return tc
}

func (s *Server) untrackHandoffConn(conn *trackedHandoffConn) {
	if s == nil || conn == nil {
		return
	}
	s.trackedConnMu.Lock()
	delete(s.trackedConns, conn)
	s.dropTrackedPeerLocked(conn)
	s.trackedConnMu.Unlock()
	Stats.ActiveConns.Add(-1)
	if conn.ipKey != "" {
		if conn.ipFromInFlig {
			s.perIPLimiter.release(conn.ipKey)
		} else {
			s.perIPConnLimiter.Load().release(conn.ipKey)
		}
	}
	s.releaseTrackedConn()
}

func (s *Server) closeTrackedHandoffConns() {
	s.trackedConnMu.Lock()
	tracked := make([]*trackedHandoffConn, 0, len(s.trackedConns))
	for conn := range s.trackedConns {
		tracked = append(tracked, conn)
	}
	s.trackedConnMu.Unlock()
	for _, conn := range tracked {
		_ = conn.Close()
	}
}

func (c *trackedHandoffConn) Close() error {
	if c == nil {
		return nil
	}
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.Close()
		if c.server != nil {
			c.server.untrackHandoffConn(c)
		}
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (s *Server) loadCerts() error {
	var acmeDomains []string

	if len(s.config.Certs) > 0 {
		for _, cc := range s.config.Certs {
			if cc.Source == CertSelfSigned && (cc.CertFile != "" || cc.KeyFile != "") {
				cc.Source = CertManual
			}
			switch cc.Source {
			case CertSelfSigned:
				der, priv, err := GenerateSelfSignedForDomain(cc.Domain)
				if err != nil {
					return err
				}
				s.certStore.AddCert(NewCertEntryFromDER(cc.Domain, der, priv, CertSelfSigned))
			case CertManual:
				if cc.CertFile == "" || cc.KeyFile == "" {
					return fmt.Errorf("certificate %q: %w", cc.Domain, errCertPairIncomplete)
				}
				certPEM, err := os.ReadFile(cc.CertFile)
				if err != nil {
					return err
				}
				keyPEM, err := os.ReadFile(cc.KeyFile)
				if err != nil {
					return err
				}
				entry, err := NewCertEntryFromPEM(cc.Domain, certPEM, keyPEM, CertManual)
				if err != nil {
					return err
				}
				if err := entry.loadOCSPStapleFile(cc.OCSPStapleFile); err != nil {
					return err
				}
				s.certStore.AddCert(entry)
			case CertACME:
				acmeDomains = append(acmeDomains, cc.Domain)
			default:
				return fmt.Errorf("certificate %q: unsupported source %d", cc.Domain, cc.Source)
			}
		}
	}

	if s.config.ACME != nil {
		cfg := *s.config.ACME
		seen := make(map[string]struct{}, len(cfg.Domains)+len(acmeDomains))
		for _, d := range cfg.Domains {
			seen[d] = struct{}{}
		}
		for _, d := range acmeDomains {
			if _, ok := seen[d]; !ok {
				cfg.Domains = append(cfg.Domains, d)
				seen[d] = struct{}{}
			}
		}
		if ai := newACMEIntegration(cfg, s); ai != nil {
			s.replaceACME(ai)
			s.logger().Info("ACME enabled", "domains", cfg.Domains)
		}
	} else if len(acmeDomains) > 0 {
		cfg := ACMEConfig{Domains: acmeDomains}
		if ai := newACMEIntegration(cfg, s); ai != nil {
			s.replaceACME(ai)
			s.logger().Info("ACME enabled", "domains", acmeDomains)
		}
	}

	if len(s.config.Certs) > 0 || s.acme.Load() != nil {
		if s.config.DefaultDomain != "" {
			s.certStore.SetDefault(s.config.DefaultDomain)
		}
		return nil
	}

	chainDER, privKey, err := loadOrGenerateCertChain(s.config.TLSCertFile, s.config.TLSKeyFile)
	if err != nil {
		return err
	}
	source := CertSelfSigned
	if s.config.TLSCertFile != "" || s.config.TLSKeyFile != "" {
		source = CertManual
	}
	s.certStore.AddCert(newCertEntryFromChainDER("localhost", chainDER, privKey, source))
	return nil
}

func (s *Server) primeTLSCertificates() {
	ai := s.acme.Load()
	if ai == nil {
		return
	}
	before := len(s.certStore.ListCerts())
	if before == 0 {
		s.logger().Info("ACME obtaining initial certificates before opening HTTPS listeners")
	}
	ai.primeInitial()
	after := len(s.certStore.ListCerts())
	if after == 0 {
		domains := ai.domainsSnapshot()
		if len(domains) == 0 {
			s.logger().Warn("ACME is enabled but no TLS certificates are loaded yet")
			return
		}
		s.logger().Warn("ACME has no usable certificate yet; HTTPS handshakes will fail until one is obtained", "domains", domains)
		return
	}
	if before == 0 {
		s.logger().Info("ACME certificates ready", "count", after)
	}
}

func (s *Server) rebuildFallbackTLSConfig() {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		NextProtos: s.tlsNextProtos(),
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			entry := s.certStore.Lookup(hello.ServerName)
			if entry != nil {
				return &entry.TLSCert, nil
			}
			return nil, ErrNoCertForSNI
		},
	}
	s.fallbackTLS.Store(cfg)
}

// Shutdown gracefully drains in-flight connections and stops ACME renewal, rate-limit cleanup, the proxy, and listener goroutines. The provided context bounds how long the drain may take.
//
// Example: ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second); defer cancel(); s.Shutdown(ctx)
// Example: s.Shutdown(context.Background())
func (s *Server) Shutdown(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok && s.config.ShutdownTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.config.ShutdownTimeout)
		defer cancel()
	}
	s.shutdownOnce.Do(func() {
		s.tlsRuntimeOnce.Do(func() {})
		s.shuttingDown.Store(true)
		close(s.done)
		s.wakeAllForShutdown()
		s.quicTimers.goAwayAll()
		if ai := s.acme.Load(); ai != nil {
			ai.Stop()
		}
		if pe := s.proxy.Load(); pe != nil {
			pe.Stop()
		}
		if rl := s.rateLimitEngine.Load(); rl != nil {
			rl.Stop()
		}
		if s.perIPLimiter != nil {
			s.perIPLimiter.Stop()
		}
		s.perIPConnLimiter.Load().Stop()
		for _, ln := range s.listeners {
			ln.Close()
		}
		if s.activeConns.Load() <= 0 {
			s.drainOnce.Do(func() { close(s.drainDone) })
		}
	})

	select {
	case <-s.drainDone:
		s.x25519Pool.Close()
		return nil
	case <-ctx.Done():
		s.cancelInFlightForShutdown()
		s.quicTimers.closeAll(ErrServerShutdown)
		s.closeTrackedHandoffConns()
		s.x25519Pool.Close()
		return ctx.Err()
	}
}

type shutdownWaker interface {
	wakeForShutdown()
}

func (s *Server) addShutdownWaker(w shutdownWaker) {
	s.wakersMu.Lock()
	if s.wakers == nil {
		s.wakers = make(map[shutdownWaker]struct{})
	}
	s.wakers[w] = struct{}{}
	s.wakersMu.Unlock()
}

func (s *Server) removeShutdownWaker(w shutdownWaker) {
	s.wakersMu.Lock()
	delete(s.wakers, w)
	s.wakersMu.Unlock()
}

type inFlightCanceller interface {
	cancelInFlight(cause error)
}

func (s *Server) cancelInFlightForShutdown() {
	s.wakersMu.Lock()
	defer s.wakersMu.Unlock()
	for w := range s.wakers {
		if c, ok := w.(inFlightCanceller); ok {
			c.cancelInFlight(ErrServerShutdown)
		}
	}
}

func (s *Server) wakeAllForShutdown() {
	s.wakersMu.Lock()
	defer s.wakersMu.Unlock()
	for w := range s.wakers {
		w.wakeForShutdown()
	}
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

// NewH1StreamWriter returns a pooled H1StreamWriter initialized for the given
// TLS connection and AEAD writer, wired to the server's configured
// bandwidth limiter and Server header.
//
// Example: w := s.NewH1StreamWriter(conn, aeadWriter)
func (s *Server) NewH1StreamWriter(conn net.Conn, writer *TrafficAEAD) *H1StreamWriter {
	w := H1StreamWriterPool.Get().(*H1StreamWriter)
	w.conn = conn
	w.writer = writer
	w.limiter = s.newConnLimiter()
	w.global = s.globalLimiter
	w.serverName = s.config.ServerName
	w.altSvc = s.altSvcFor(true)
	w.maxWrite = s.config.MaxWriteSize
	w.written = 0
	w.method = ""
	w.headersSent = false
	w.chunked = true
	w.suppressBody = false
	w.closeAfter = false
	w.cors.reset()
	return w
}

// NewPlainH1StreamWriter returns a pooled PlainH1StreamWriter initialized for
// the given plain (non-TLS) connection, wired to the server's configured
// bandwidth limiter and Server header.
//
// Example: w := s.NewPlainH1StreamWriter(conn)
func (s *Server) NewPlainH1StreamWriter(conn net.Conn) *PlainH1StreamWriter {
	w := PlainH1StreamWriterPool.Get().(*PlainH1StreamWriter)
	w.conn = conn
	w.limiter = s.newConnLimiter()
	w.global = s.globalLimiter
	w.serverName = s.config.ServerName
	w.maxWrite = s.config.MaxWriteSize
	w.written = 0
	w.method = ""
	w.headersSent = false
	w.chunked = true
	w.suppressBody = false
	w.closeAfter = false
	w.cors.reset()
	return w
}

func (s *Server) rootFastEligible() bool {
	if s.rateLimitEngine.Load() != nil ||
		s.corsEngine.Load() != nil ||
		s.config.EnableCompress ||
		s.perIPLimiter != nil ||
		s.trustedProxies.active ||
		s.onRequestHooks.Load() != nil ||
		s.onResponseHooks.Load() != nil {
		return false
	}
	if pe := s.proxy.Load(); pe != nil {
		return false
	}
	return true
}

func (s *Server) tryAcquireRequestSlot() bool {
	if s.config.MaxConcurrentReqs <= 0 {
		return true
	}
	current := s.activeReqs.Add(1)
	if current > s.config.MaxConcurrentReqs {
		s.activeReqs.Add(-1)
		return false
	}
	return true
}

func (s *Server) releaseRequestSlot() {
	if s.config.MaxConcurrentReqs > 0 {
		s.activeReqs.Add(-1)
	}
}

func (s *Server) tryReserveBodyBytes(n int) bool {
	if n <= 0 || s == nil || s.config.MaxInFlightBodyBytes < 0 {
		return true
	}
	limit := s.config.MaxInFlightBodyBytes
	if int64(n) > limit {
		return false
	}
	if limit <= bodyBudgetAddPathMaxLimit {
		if s.inFlightBodyBytes.Add(int64(n)) > limit {
			s.inFlightBodyBytes.Add(-int64(n))
			return false
		}
		return true
	}
	for {
		used := s.inFlightBodyBytes.Load()
		if int64(n) > limit-used {
			return false
		}
		if s.inFlightBodyBytes.CompareAndSwap(used, used+int64(n)) {
			return true
		}
	}
}

func (s *Server) releaseBodyBytes(n int64) {
	if n <= 0 || s == nil || s.config.MaxInFlightBodyBytes < 0 {
		return
	}
	if s.inFlightBodyBytes.Add(-n) < 0 {
		s.inFlightBodyBytes.Add(n)
	}
}

func (s *Server) bodyAdmissionSize(declared int64, received int) int64 {
	if declared <= 0 || s.limits.Load().bodyTooLarge(declared) {
		return int64(received)
	}
	return declared
}

func (s *Server) admitBody(n int64, force bool) bool {
	if n <= 0 || s.config.MaxInFlightBodyBytes < 0 {
		return true
	}
	if force {
		s.admittedBodyBytes.Add(n)
		return true
	}
	limit := s.config.MaxInFlightBodyBytes
	for {
		used := s.admittedBodyBytes.Load()
		if used > 0 && n > limit-used {
			return false
		}
		if s.admittedBodyBytes.CompareAndSwap(used, used+n) {
			return true
		}
	}
}

func (s *Server) releaseAdmittedBody(n int64) {
	if n <= 0 || s.config.MaxInFlightBodyBytes < 0 {
		return
	}
	s.admittedBodyBytes.Add(-n)
	if now := turbo.UnixNano(); now-s.lastBodyRelease.Load() >= bodyReleaseStampEveryNs {
		s.lastBodyRelease.Store(now)
	}
}

func (s *Server) bodyAdmissionStalled(now int64) bool {
	return now-s.lastBodyRelease.Load() >= s.bodyAdmissionMaxWait()
}

func (s *Server) bodyAdmissionMaxWait() int64 {
	if s.bodyAdmissionWait > 0 {
		return s.bodyAdmissionWait
	}
	return bodyAdmissionDefaultWaitNs
}

func (s *Server) bodyAdmissionFits(n int64) bool {
	if s.config.MaxInFlightBodyBytes < 0 {
		return true
	}
	used := s.admittedBodyBytes.Load()
	return used <= 0 || n <= s.config.MaxInFlightBodyBytes-used
}

const (
	bodyAdmissionDefaultWaitNs = int64(3 * time.Second)
	bodyAdmissionHardWaitScale = 10
	bodyReleaseStampEveryNs    = int64(time.Millisecond)
	bodyBudgetConnShareDivisor = 8
	bodyBudgetPressureDivisor  = 2
	bodyBudgetAddPathMaxLimit  = 1 << 40
)

func (s *Server) connBodyShare() int64 {
	limit := s.config.MaxInFlightBodyBytes
	maxBody := s.limits.Load().MaxBodySize
	if maxBody < 0 {
		return limit
	}
	return min(max(limit/bodyBudgetConnShareDivisor, maxBody), limit)
}

func (s *Server) bodyBudgetUnderPressure(n int) bool {
	return s.inFlightBodyBytes.Load()+int64(n) > s.config.MaxInFlightBodyBytes/bodyBudgetPressureDivisor
}

func (s *Server) tryReserveConnBodyBytes(connReserved *atomic.Int64, n int) bool {
	if n <= 0 || s == nil || s.config.MaxInFlightBodyBytes < 0 {
		return true
	}
	if connReserved.Add(int64(n)) > s.connBodyShare() && s.bodyBudgetUnderPressure(n) {
		connReserved.Add(-int64(n))
		return false
	}
	if !s.tryReserveBodyBytes(n) {
		connReserved.Add(-int64(n))
		return false
	}
	return true
}

func (s *Server) releaseConnBodyBytes(connReserved *atomic.Int64, n int64) {
	if n <= 0 || s == nil || s.config.MaxInFlightBodyBytes < 0 {
		return
	}
	if connReserved != nil {
		connReserved.Add(-n)
	}
	s.releaseBodyBytes(n)
}

func (s *Server) computeFastDispatch() {
	if !s.Router.built.Load() {
		s.fastDispatch.Store(false)
		s.plainRootFast.Store(nil)
		s.h2RootFast.Store(nil)
		return
	}
	rootFast := s.rootFastEligible()
	fast := rootFast && s.config.MaxConcurrentReqs <= 0
	s.fastDispatch.Store(fast)
	memoizeRoot := rootFast && !s.clientAuthConfigured() && !s.config.JA4Fingerprint
	s.computePlainRootFastResponse(memoizeRoot)
	s.computeH2RootFastResponse(memoizeRoot)
}

func (s *Server) computePlainRootFastResponse(fast bool) {
	s.rootFastMu.Lock()
	s.plainRootFast.Store(s.attachPlainAltSvc(s.buildPlainRootFastResponse(fast)))
	s.rootFastMu.Unlock()
}

const (
	rootProbeHost       = "root-probe.invalid"
	rootProbeRemoteAddr = "192.0.2.1:65535"
)

var rootProbeHeaders = [][2]string{
	{"Host", rootProbeHost},
	{"User-Agent", "root-probe"},
	{"Accept", "text/root-probe"},
	{"Accept-Language", "x-root-probe"},
	{"Cookie", "root_probe=1"},
	{"Authorization", "Bearer root-probe"},
	{"Origin", "https://" + rootProbeHost},
	{"Connection", "Upgrade"},
	{"Upgrade", "websocket"},
	{"Sec-WebSocket-Version", "13"},
	{"Sec-WebSocket-Key", "cm9vdC1wcm9iZS1rZXktMDE="},
}

func (s *Server) rootHandlerIgnoresRequest(handler HandlerFunc, bare *Request, bareResp *Response) (stable bool) {
	defer func() {
		if recover() != nil {
			stable = false
		}
	}()
	req := Request{Method: bare.Method, Path: bare.Path, Proto: bare.Proto, server: bare.server,
		Host: rootProbeHost, RemoteAddr: rootProbeRemoteAddr, Headers: slices.Clone(rootProbeHeaders)}
	resp := Response{
		StatusCode: 200,
		Headers:    make([][2]string, 0, 8),
		body:       make([]byte, 0, 4096),
	}
	if bareResp.lazyReq != nil {
		resp.lazyReq = &req
	}
	handler(&req, &resp)
	if req.hijacked || resp.IsStreamed() {
		return false
	}
	return bytes.Equal(appendPlainResponseMode(bareResp, nil, true, true), appendPlainResponseMode(&resp, nil, true, true))
}

func (s *Server) buildPlainRootFastResponse(fast bool) *plainRootFastResponse {
	if !fast || len(s.Router.globalMiddleware) != 0 || s.Router.rootGetWrapped {
		return nil
	}
	handler := s.lookupStaticHandler(methodGET, "/")
	if handler == nil {
		return nil
	}
	req := Request{Method: "GET", Path: "/", Proto: "HTTP/1.1", server: s}
	resp := Response{
		StatusCode: 200,
		Headers:    make([][2]string, 0, 8),
		body:       make([]byte, 0, 4096),
	}
	resp.lazyReq = &req
	handler(&req, &resp)
	if req.hijacked || resp.IsStreamed() || headersHaveFold(resp.Headers, "set-cookie") || !s.rootHandlerIgnoresRequest(handler, &req, &resp) {
		return nil
	}
	if s.config.MaxWriteSize > 0 && int64(resp.transmittedBodyLen()) > s.config.MaxWriteSize {
		return nil
	}
	keepAlive := appendPlainResponseMode(&resp, make([]byte, 0, resp.BodyLen()+128), true, true)
	closeResp := appendPlainResponseMode(&resp, make([]byte, 0, len(keepAlive)), false, true)
	if len(keepAlive) == 0 || len(closeResp) == 0 {
		return nil
	}
	keepAliveTLS := make([]byte, len(keepAlive)+1)
	copy(keepAliveTLS, keepAlive)
	keepAliveTLS[len(keepAlive)] = 0x17
	closeTLS := make([]byte, len(closeResp)+1)
	copy(closeTLS, closeResp)
	closeTLS[len(closeResp)] = 0x17
	maxHeaderCount := s.config.MaxHeaderCount
	if maxHeaderCount <= 0 {
		maxHeaderCount = defaultMaxHeaderCount
	}
	return &plainRootFastResponse{
		getKeepAlive:     keepAlive,
		getClose:         closeResp,
		getKeepAliveTLS:  keepAliveTLS,
		getCloseTLS:      closeTLS,
		handlerAltSvc:    headersHaveFold(resp.Headers, altSvcHeaderName),
		maxHeaderCount:   maxHeaderCount,
		uncountedHeadLen: rootFastUncountedHeadLen(maxHeaderCount),
	}
}

func (s *Server) computeH2RootFastResponse(fast bool) {
	s.rootFastMu.Lock()
	s.h2RootFast.Store(s.attachAltSvc(s.buildH2RootFastResponse(fast)))
	s.rootFastMu.Unlock()
}

func (s *Server) buildH2RootFastResponse(fast bool) *h2RootFastResponse {
	if !fast || !s.http2Enabled() || len(s.Router.globalMiddleware) != 0 || s.Router.rootGetWrapped {
		return nil
	}
	handler := s.lookupStaticHandler(methodGET, "/")
	if handler == nil {
		return nil
	}
	req := Request{Method: "GET", Path: "/", Proto: "HTTP/2"}
	resp := Response{
		StatusCode: 200,
		Headers:    make([][2]string, 0, 8),
		body:       make([]byte, 0, 4096),
	}
	handler(&req, &resp)
	if req.hijacked || resp.IsStreamed() || headersHaveFold(resp.Headers, "set-cookie") || !s.rootHandlerIgnoresRequest(handler, &req, &resp) {
		return nil
	}
	if s.config.MaxWriteSize > 0 && int64(resp.transmittedBodyLen()) > s.config.MaxWriteSize {
		return nil
	}

	enc := HpackEncoder{}
	headerPayload := make([]byte, 0, resp.BodyLen()+128)
	enc.Reset(headerPayload)
	encodeH2ResponseHeaders(&enc, resp.StatusCode, resp.ContentType, int64(resp.headerContentLength()), resp.Headers, s.config.ServerName)

	fastResp := newH2RootFastResponse(append([]byte(nil), enc.Buf...), append([]byte(nil), resp.transmittedBodyBytes()...))
	fastResp.handlerAltSvc = headersHaveFold(resp.Headers, altSvcHeaderName)
	return fastResp
}

func newH2RootFastResponse(headerPayload, body []byte) *h2RootFastResponse {
	fastResp := &h2RootFastResponse{
		headerPayload: headerPayload,
		body:          body,
	}
	if len(headerPayload) <= H2DefaultMaxFrameSize && len(body) <= int(H2DefaultMaxFrameSize) {
		framed := make([]byte, 0, len(fastResp.headerPayload)+len(body)+18)
		if len(body) == 0 {
			framed = appendH2Frame(framed, H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, 0, fastResp.headerPayload)
			fastResp.dataFrameOff = -1
		} else {
			framed = appendH2Frame(framed, H2FrameHeaders, H2FlagEndHeaders, 0, fastResp.headerPayload)
			fastResp.dataFrameOff = len(framed)
			framed = appendH2Frame(framed, H2FrameData, H2FlagEndStream, 0, body)
		}
		fastResp.framed = framed
		if len(framed)+1 <= MaxRecordPayload {
			fastResp.tlsInner = make([]byte, len(framed)+1)
			copy(fastResp.tlsInner, framed)
			fastResp.tlsInner[len(framed)] = 0x17
			fastResp.headerIDOff = 5
			fastResp.dataIDOff = -1
			if fastResp.dataFrameOff >= 0 {
				fastResp.dataIDOff = fastResp.dataFrameOff + 5
			}
		}
	}
	return fastResp
}

func (s *Server) lookupStaticHandler(methodIdx int, path string) HandlerFunc {
	if methodIdx < 0 || methodIdx >= len(s.Router.staticPaths) {
		return nil
	}
	paths := s.Router.staticPaths[methodIdx]
	if len(paths) == 0 {
		return nil
	}
	hashes := s.Router.staticHashes[methodIdx]
	handlers := s.Router.staticHandlers[methodIdx]
	mask := s.Router.staticMask[methodIdx]
	h := pathQuickHash(path)
	idx := h & mask
	for hashes[idx] != 0 {
		if hashes[idx] == h && paths[idx] == path {
			return handlers[idx]
		}
		idx = (idx + 1) & mask
	}
	return nil
}

// SetProxy installs a reverse-proxy engine, replacing any existing one.
//
// Example: s.SetProxy(NewProxyEngine())
// Example: s.SetProxy(pe)
func (s *Server) SetProxy(pe *ProxyEngine) {
	s.proxy.Store(pe)
	s.computeFastDispatch()
}

// Proxy returns the server's reverse-proxy engine, or nil if none is configured.
func (s *Server) Proxy() *ProxyEngine {
	return s.proxy.Load()
}

// AddProxyDomain registers a reverse-proxy domain, creating the proxy engine if needed; safe to call at runtime. When a request host matches a proxy domain, the proxy runs before local router handlers.
//
// Example: s.AddProxyDomain(DomainConfig{Domain: "api.example.com", Backends: []BackendConfig{{Addr: "10.0.0.1:8080"}}})
// Example: s.AddProxyDomain(DomainConfig{Domain: "api.example.com", Backends: []BackendConfig{{Addr: "10.0.0.1:8080", Weight: 3}, {Addr: "10.0.0.2:8080", Weight: 1}}, Balancer: LBWeightedRR, MaxRetries: 2, HealthCheck: HealthCheckConfig{Path: "/health", Interval: 10 * time.Second, Timeout: 2 * time.Second}})
func (s *Server) AddProxyDomain(cfg DomainConfig) {
	s.ensureProxyEngine().AddDomain(cfg)
	s.computeFastDispatch()
}

func (s *Server) ensureProxyEngine() *ProxyEngine {
	if pe := s.proxy.Load(); pe != nil {
		return pe
	}
	s.proxy.CompareAndSwap(nil, NewProxyEngine())
	return s.proxy.Load()
}

// RemoveProxyDomain removes a domain and cleans up health checkers and connection pools for all its backends.
//
// Example: s.RemoveProxyDomain("api.example.com")
// Example: s.RemoveProxyDomain("static.example.com")
func (s *Server) RemoveProxyDomain(domain string) {
	pe := s.proxy.Load()
	if pe != nil {
		pe.RemoveDomain(domain)
	}
	s.computeFastDispatch()
}

// OnProxyError registers a callback invoked whenever a backend request fails, e.g. for alerting or structured logging.
//
// Example: s.OnProxyError(func(pe ProxyError) { log.Printf("proxy error: domain=%s backend=%s err=%v", pe.Domain, pe.Backend, pe.Err) })
// Example: s.OnProxyError(func(pe ProxyError) { metrics.Inc("proxy_errors") })
func (s *Server) OnProxyError(fn ProxyErrorFunc) {
	s.ensureProxyEngine().liveOnError.Store(&fn)
	s.computeFastDispatch()
}

// OnProxyRequest registers a callback invoked before a request is forwarded to a backend; modify pr.Headers or pr.Host to alter the outgoing request, or return false to reject with 502.
//
// Example: s.OnProxyRequest(func(pr *ProxyRequest) bool { pr.Headers = append(pr.Headers, [2]string{"X-Forwarded-For", pr.ClientAddr}); return true })
// Example: s.OnProxyRequest(func(pr *ProxyRequest) bool { return pr.Host != "blocked.example.com" })
func (s *Server) OnProxyRequest(fn ProxyInterceptFunc) {
	s.ensureProxyEngine().liveOnRequest.Store(&fn)
	s.computeFastDispatch()
}

// OnProxyResponse registers a callback invoked after a backend responds (or a cache hit is served); modify pr.Headers or pr.StatusCode before they reach the client, or call pr.CacheThis to store the response.
//
// Example: s.OnProxyResponse(func(pr *ProxyResponse) { pr.Headers = append(pr.Headers, [2]string{"X-Proxy-By", "ALOS"}) })
// Example: s.OnProxyResponse(func(pr *ProxyResponse) { if pr.StatusCode == 200 { pr.CacheThis() } })
func (s *Server) OnProxyResponse(fn ProxyResponseFunc) {
	s.ensureProxyEngine().liveOnResponse.Store(&fn)
	s.computeFastDispatch()
}

// SetProxyCache enables proxy response caching, keyed by method + host + path (including the query string). See ProxyCacheConfig for per-path rules, total budget, entry-size limits, and pre-compression.
//
// Example: s.SetProxyCache(ProxyCacheConfig{MaxEntrySize: 4 << 20, MaxTotalBytes: 256 << 20, DefaultMaxAge: 5 * time.Minute})
// Example: s.SetProxyCache(ProxyCacheConfig{PreCompress: true, CompressLevel: 6, CompressMinLen: 512, Rules: []CacheRule{{PathPrefix: "/api/", MaxAge: 30 * time.Second}, {PathPrefix: "/static/", MaxAge: 24 * time.Hour}}})
func (s *Server) SetProxyCache(cfg ProxyCacheConfig) {
	s.ensureProxyEngine().replaceCache(cfg)
	s.computeFastDispatch()
}

func (s *Server) activeProxyCache() *ProxyCache {
	if pe := s.proxy.Load(); pe != nil {
		return pe.activeCache()
	}
	return nil
}

// ProxyCacheStats returns current cache metrics: number of entries, total bytes used, cumulative hits, and cumulative misses.
func (s *Server) ProxyCacheStats() (entries int64, totalBytes int64, hits uint64, misses uint64) {
	cache := s.activeProxyCache()
	if cache == nil {
		return 0, 0, 0, 0
	}
	return cache.Stats()
}

// PurgeProxyCache removes a single cached response by method, host, and path, reporting whether an entry was found and removed.
//
// Example: s.PurgeProxyCache("GET", "example.com", "/index.html")
// Example: s.PurgeProxyCache("GET", "api.example.com", "/v1/users")
func (s *Server) PurgeProxyCache(method, host, path string) bool {
	cache := s.activeProxyCache()
	if cache == nil {
		return false
	}
	return cache.Purge(method, host, path)
}

// PurgeAllProxyCache drops every entry in the response cache.
func (s *Server) PurgeAllProxyCache() {
	cache := s.activeProxyCache()
	if cache == nil {
		return
	}
	cache.PurgeAll()
}

// PurgeDomainCache removes all cached responses for the given domain and returns the number of entries purged.
//
// Example: s.PurgeDomainCache("example.com")
// Example: s.PurgeDomainCache("api.example.com")
func (s *Server) PurgeDomainCache(domain string) int64 {
	cache := s.activeProxyCache()
	if cache == nil {
		return 0
	}
	return cache.PurgeDomain(domain)
}

// OnRequest registers a hook run before routing each request; returning false stops further processing of that request. Multiple hooks run in registration order.
//
// Example: s.OnRequest(func(req *Request, resp *Response) bool { return true })
// Example: s.OnRequest(func(req *Request, resp *Response) bool { if req.Path == "/blocked" { resp.Status(403); return false }; return true })
func (s *Server) OnRequest(fn func(*Request, *Response) bool) {
	s.hookMu.Lock()
	next := appendHook(s.onRequestHooks.Load(), fn)
	s.onRequestHooks.Store(&next)
	s.hookMu.Unlock()
	s.computeFastDispatch()
}

func appendHook[T any](cur *[]T, fn T) []T {
	var next []T
	if cur != nil {
		next = append(make([]T, 0, len(*cur)+1), *cur...)
	}
	return append(next, fn)
}

// OnResponse registers a hook run after each handler completes. Multiple hooks run in registration order.
//
// Example: s.OnResponse(func(req *Request, resp *Response) { log.Printf("%s %d", req.Path, resp.StatusCode) })
// Example: s.OnResponse(func(req *Request, resp *Response) { resp.SetHeader("X-Served-By", "ALOS") })
func (s *Server) OnResponse(fn func(*Request, *Response)) {
	s.hookMu.Lock()
	next := appendHook(s.onResponseHooks.Load(), fn)
	s.onResponseHooks.Store(&next)
	s.hookMu.Unlock()
	s.computeFastDispatch()
}

func (s *Server) dispatch(req *Request, resp *Response) {
	loopRefusal := req.takeLoopRateLimitRefusal()
	if !s.tryAcquireRequestSlot() {
		statsBlocked()
		resp.Status(503).String("Service Unavailable")
		return
	}
	defer s.releaseRequestSlot()

	if s.trustedProxies.active {
		applyTrustedRealIP(req, s.trustedProxies)
	}

	clientIP := extractIP(req.RemoteAddr)
	if s.perIPLimiter != nil {
		slot, ok := s.perIPLimiter.hold(clientIP, s.perIPRequestLimit())
		if !ok {
			statsBlocked()
			resp.Status(429).String("Too Many Requests")
			return
		}
		if slot != nil {
			defer func() {
				if req.connTakenOver && s.trustedProxies.active {
					return
				}
				slot.release()
			}()
		}
	}

	if !s.runRequestHooks(req, resp) {
		return
	}

	cors := s.corsEngine.Load()
	var corsSnap *corsSnapshot
	if cors != nil {
		corsSnap = cors.snapshot.Load()
	}
	defer func() {
		if corsSnap != nil {
			req.streamCORS = streamCORSPolicy{}
		}
		if hooks := s.onResponseHooks.Load(); hooks != nil {
			for _, hook := range *hooks {
				hook(req, resp)
			}
		}
		if s.config.EnableCompress && !req.hijacked {
			applyConfiguredCompression(req, resp, CompressConfig{
				Level:       s.config.CompressLevel,
				MinSize:     s.config.CompressMinSize,
				BrotliLevel: s.config.CompressBrotliLevel,
			})
		}
		if s.config.MaxWriteSize > 0 && int64(resp.transmittedBodyLen()) > s.config.MaxWriteSize {
			resp.Reset()
			resp.Status(500).String("Response Too Large")
		}
		if corsSnap != nil {
			cors.applyCORS(corsSnap, req, resp)
		}
	}()

	if corsSnap != nil {
		if req.Method == "OPTIONS" {
			resp.Status(204)
			return
		}
		req.streamCORS = streamCORSPolicy{engine: cors, snap: corsSnap}
	}

	if loopRefusal.refused() {
		answerRateLimited(s.rateLimitEngine.Load(), loopRefusal.rule, loopRefusal.retryAfter, req, resp)
		return
	}
	if s.rateLimitRefused(clientIP, req, resp) {
		return
	}

	if pe := s.proxy.Load(); pe != nil && req.Host != "" {
		if pe.Handle(req, resp) {
			return
		}
	}
	if ds := s.matchHTTPRoute(req); ds != nil {
		preferRawRoutePath(req)
		httpRouteEngine.serveDomain(ds, stripPort(req.Host), req, resp)
		return
	}
	promoteRequestStrings(req)
	handler := s.Router.Lookup(req.Method, req.Path, req)
	handler(req, resp)
}

func (s *Server) perIPRequestLimit() int64 {
	if limit := s.config.MaxRequestsPerIP; limit > 0 {
		return limit
	}
	return s.perIPInFlightLimit()
}

func (s *Server) runRequestHooks(req *Request, resp *Response) bool {
	hooks := s.onRequestHooks.Load()
	if hooks == nil {
		return true
	}
	for _, hook := range *hooks {
		if !hook(req, resp) {
			return false
		}
	}
	return true
}

func (s *Server) rateLimitRefused(clientIP string, req *Request, resp *Response) bool {
	rl := s.rateLimitEngine.Load()
	if rl == nil || clientIP == "" {
		return false
	}
	allowed, cr, retryAfter := rl.Check(clientIP, req.Path)
	if allowed {
		return false
	}
	answerRateLimited(rl, cr, retryAfter, req, resp)
	return true
}

func answerRateLimited(rl *RateLimitEngine, cr *compiledRule, retryAfter time.Duration, req *Request, resp *Response) {
	statsBlocked()
	promoteRequestStrings(req)
	event := RateLimitEvent{
		IP:         extractIP(req.RemoteAddr),
		Path:       req.Path,
		RetryAfter: retryAfter,
	}
	if cr != nil {
		event.Rule = cr.rule
	}
	if cr != nil && cr.rule.OnLimit != nil && cr.rule.OnLimit(event, req, resp) {
		return
	}
	if onLimit := rl.limitHook(); onLimit != nil && onLimit(event, req, resp) {
		return
	}
	answerTooManyRequests(resp, retryAfter)
}

func answerTooManyRequests(resp *Response, retryAfter time.Duration) {
	var buf [20]byte
	secs := appendUint(buf[:0], int64(retryAfter.Seconds())+1)
	resp.Status(429).
		SetHeaderUnsafe("retry-after", string(secs)).
		String("Too Many Requests")
}

// SetHTTPRoutes configures port-80 HTTP routes that proxy plain HTTP traffic to backend servers instead of redirecting to HTTPS, replacing any existing HTTP routes.
//
// Example: s.SetHTTPRoutes([]HTTPRoute{{PathPrefix: "/api/", Backend: "10.0.0.5:3000"}})
// Example: s.SetHTTPRoutes([]HTTPRoute{{PathPrefix: "/", Backend: "10.0.0.6:8080", HostHeader: "backend.local"}})
func (s *Server) SetHTTPRoutes(routes []HTTPRoute) {
	s.ensureHTTPRouter().SetRoutes(routes)
	if debugFlag.Load() {
		Dbg("[HTTP-ROUTE] %d route(s) configured", len(routes))
	}
}

// AddHTTPRoute appends a single port-80 HTTP proxy route without replacing existing ones.
//
// Example: s.AddHTTPRoute(HTTPRoute{PathPrefix: "/api/", Backend: "10.0.0.5:3000"})
// Example: s.AddHTTPRoute(HTTPRoute{PathPrefix: "/", Backend: "10.0.0.6:8080", HostHeader: "backend.local"})
func (s *Server) AddHTTPRoute(route HTTPRoute) {
	s.ensureHTTPRouter().AddRoute(route)
	if debugFlag.Load() {
		Dbg("[HTTP-ROUTE] added: %s -> %s", route.PathPrefix, route.Backend)
	}
}

// RemoveHTTPRoute removes the port-80 HTTP proxy route with the given path prefix.
//
// Example: s.RemoveHTTPRoute("/api/")
// Example: s.RemoveHTTPRoute("/")
func (s *Server) RemoveHTTPRoute(pathPrefix string) {
	if hr := s.httpRouter.Load(); hr != nil {
		hr.RemoveRoute(pathPrefix)
		if debugFlag.Load() {
			Dbg("[HTTP-ROUTE] removed: %s", pathPrefix)
		}
	}
}

// SetCORS sets or replaces the server's CORS policy.
//
// Example: s.SetCORS(CORSConfig{AllowOrigins: []string{"*"}})
// Example: s.SetCORS(CORSConfig{AllowOrigins: []string{"https://example.com"}, AllowMethods: []string{"GET", "POST"}, AllowCredentials: true})
func (s *Server) SetCORS(cfg CORSConfig) {
	s.runtimeSetupMu.Lock()
	s.adoptAssignedEnginesLocked()
	if ce := s.corsEngine.Load(); ce != nil {
		ce.Update(cfg)
	} else {
		ce = NewCORSEngine(cfg)
		s.CORS = ce
		s.corsEngine.Store(ce)
	}
	s.runtimeSetupMu.Unlock()
	s.computeFastDispatch()
}

func (s *Server) ensureHTTPRouter() *HTTPRouter {
	if hr := s.httpRouter.Load(); hr != nil {
		return hr
	}
	s.httpRouter.CompareAndSwap(nil, newHTTPRouter())
	return s.httpRouter.Load()
}

// UpdateCORS replaces the server's CORS policy; it is an alias for SetCORS.
//
// Example: s.UpdateCORS(CORSConfig{AllowOrigins: []string{"https://new.example.com"}})
// Example: s.UpdateCORS(CORSConfig{AllowOrigins: []string{"*"}})
func (s *Server) UpdateCORS(cfg CORSConfig) {
	s.SetCORS(cfg)
}

func (s *Server) ensureRateLimit() *RateLimitEngine {
	s.runtimeSetupMu.Lock()
	adopted := s.adoptAssignedEnginesLocked()
	rl := s.rateLimitEngine.Load()
	created := rl == nil
	if created {
		rl = NewRateLimitEngine()
		s.RateLimit = rl
		s.rateLimitEngine.Store(rl)
	}
	s.runtimeSetupMu.Unlock()
	if created || adopted {
		s.computeFastDispatch()
	}
	return rl
}

func (s *Server) adoptAssignedEngines() {
	s.runtimeSetupMu.Lock()
	s.adoptAssignedEnginesLocked()
	s.runtimeSetupMu.Unlock()
}

func (s *Server) adoptAssignedEnginesLocked() bool {
	adopted := false
	if s.RateLimit != nil && s.rateLimitEngine.Load() == nil {
		s.rateLimitEngine.Store(s.RateLimit)
		adopted = true
	}
	if s.CORS != nil && s.corsEngine.Load() == nil {
		s.corsEngine.Store(s.CORS)
		adopted = true
	}
	return adopted
}

// SetRateLimitRules replaces all rate-limit rules; each rule matches a path pattern and enforces a per-client-IP request budget.
//
// Example: s.SetRateLimitRules([]RateLimitRule{{Path: "/api/*", MaxReqs: 100, Window: 60 * time.Second, BlockFor: 5 * time.Minute}})
// Example: s.SetRateLimitRules([]RateLimitRule{{Path: "/*", MaxReqs: 300, Window: 60 * time.Second, BlockFor: 2 * time.Minute}})
func (s *Server) SetRateLimitRules(rules []RateLimitRule) {
	s.ensureRateLimit().SetRules(rules)
}

// AddRateLimitRule appends a single rate-limit rule without replacing existing ones.
//
// Example: s.AddRateLimitRule(RateLimitRule{Path: "/login", MaxReqs: 5, Window: time.Minute, BlockFor: 10 * time.Minute})
// Example: s.AddRateLimitRule(RateLimitRule{Path: "/api/*", MaxReqs: 100, Window: time.Minute})
func (s *Server) AddRateLimitRule(rule RateLimitRule) {
	s.ensureRateLimit().AddRule(rule)
}

// RemoveRateLimitRule removes the rule matching the given path pattern.
//
// Example: s.RemoveRateLimitRule("/api/*")
// Example: s.RemoveRateLimitRule("/login")
func (s *Server) RemoveRateLimitRule(path string) {
	if rl := s.rateLimitEngine.Load(); rl != nil {
		rl.RemoveRule(path)
	}
}

// OnRateLimit registers a global callback invoked when a request is rate-limited; return true if the callback wrote the response, or false to fall through to the default 429.
//
// Example: s.OnRateLimit(func(event RateLimitEvent, req *Request, resp *Response) bool { resp.Status(429).JSON([]byte(`{"error":"too many requests"}`)); return true })
// Example: s.OnRateLimit(func(event RateLimitEvent, req *Request, resp *Response) bool { metrics.Inc("ratelimited"); return false })
func (s *Server) OnRateLimit(fn RateLimitFunc) {
	s.ensureRateLimit().liveOnLimit.Store(&fn)
}
