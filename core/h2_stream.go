//go:build linux && amd64

package core

import "sync/atomic"

const (
	// StreamIdle marks a stream that has not yet received headers.
	StreamIdle uint32 = 0
	// StreamOpen marks a stream with an active request/response in progress.
	StreamOpen uint32 = 1
	// StreamHalfClosed marks a stream whose request side has ended.
	StreamHalfClosed uint32 = 2
	// StreamClosed marks a stream that has fully completed.
	StreamClosed uint32 = 3
)

// H2Stream holds the per-stream state of an HTTP/2 request being processed
// on the epoll backend.
type H2Stream struct {
	ID          uint32
	State       atomic.Uint32
	Window      atomic.Int64
	RecvWindow  int64
	declaredLen int64
	conn        *epollConn
	handler     HandlerFunc
	route       *inlineRoute
	handlerID   uintptr

	dispatchGen     uint32
	asyncBusy       bool
	wsTunnel        bool
	abandoned       bool
	abandonCounted  bool
	endStream       bool
	respHeadersSent bool
	inlineSeq       uint64
	runFn           func()
	doneNext        *H2Stream
	busyPrev        *H2Stream
	busyNext        *H2Stream
	cancel          cancelSlot

	Method  string
	Path    string
	RawPath string
	Query   string

	Scheme      string
	Auth        string
	Headers     [][2]string
	parkedBytes int

	Body          []byte
	bodyOwner     *Server
	bodyConn      *atomic.Int64
	bodyAccounted int64
	bodyAdmitted  int64
	stallBytes    int

	respOff    int
	parkedOn   *atomic.Int64
	stalledOff int
	deadline   int64
	proxied    *proxyExchange
	headerBuf  []byte

	Trailers [][2]string

	resp Response
	req  Request
}

// Reset clears an H2Stream so it can be reused from a pool.
func (s *H2Stream) Reset() {
	if s.bodyOwner != nil {
		if s.bodyAccounted > 0 {
			s.bodyOwner.releaseConnBodyBytes(s.bodyConn, s.bodyAccounted)
		}
		s.bodyOwner.releaseAdmittedBody(s.bodyAdmitted)
	}
	s.bodyOwner = nil
	s.bodyConn = nil
	s.bodyAccounted = 0
	s.bodyAdmitted = 0
	s.ID = 0
	if s.State.Load() != StreamIdle {
		s.State.Store(StreamIdle)
	}
	if s.Window.Load() != 0 {
		s.Window.Store(0)
	}
	s.RecvWindow = 0
	s.Method = ""
	s.Path = ""
	s.RawPath = ""
	s.Query = ""
	s.Scheme = ""
	s.Auth = ""
	clear(s.Headers)
	if cap(s.Headers) > 128 {
		s.Headers = make([][2]string, 0, 16)
	} else {
		s.Headers = s.Headers[:0]
	}
	s.recycleBody()
	s.resp.releaseSentBody()
	s.req.Body = nil
	s.headerBuf = shrinkBuffer(s.headerBuf, 4096)
	s.endStream = false
	s.Trailers = nil
	s.declaredLen = -1
	s.respOff = 0
	s.respHeadersSent = false
	s.stallBytes = 0
	s.stalledOff = 0
	s.handlerID = 0
	s.unpark()
	s.deadline = 0
	s.dispatchGen = 0
	s.wsTunnel = false
	s.abandoned = false
	s.abandonCounted = false
	s.conn = nil
	s.handler = nil
	s.route = nil
}
