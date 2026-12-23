//go:build linux && amd64

package core

import (
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/guno1928/alosmap"
	"github.com/guno1928/turbo"
)

const (
	inlineSlowRun           = 2 * time.Millisecond
	inlineRepromoteRuns     = 256
	inlineRepromoteMaxShift = 12
	inlineDemoteStalls      = 8
	inlineDemoteStallWindow = 250 * time.Millisecond
	inlineDemoteSlowRun     = 100 * time.Millisecond
	replyBytesDecay         = 8
)

type inlineRoute struct {
	demoted    atomic.Bool
	structural atomic.Bool
	demotions  atomic.Int32
	fastRuns   atomic.Int64
	stalls     atomic.Int32
	stallStart atomic.Int64
	replyBytes atomic.Int64
	trustAfter atomic.Int64
}

func (st *inlineRoute) noteReply(bytes int) {
	known := st.replyBytes.Load()
	st.replyBytes.Store(max(int64(bytes), known-known/replyBytesDecay))
}

func (st *inlineRoute) recordStall(now int64) bool {
	if now-st.stallStart.Load() > int64(inlineDemoteStallWindow) {
		st.stallStart.Store(now)
		st.stalls.Store(1)
		return inlineDemoteStalls <= 1
	}
	return st.stalls.Add(1) >= inlineDemoteStalls
}

func (rt *Route) Inline() *Route {
	if rt.node != nil && rt.node.handler != nil {
		rt.node.inline = true
	}
	return rt
}

func handlerIdentity(h HandlerFunc) uintptr {
	return *(*uintptr)(unsafe.Pointer(&h))
}

func (r *Router) registerInline(h HandlerFunc) HandlerFunc {
	unique := func(req *Request, resp *Response) { h(req, resp) }
	if r.inlineHandlers == nil {
		r.inlineHandlers = alosmap.NewTyped[uintptr, bool]()
	}
	r.inlineHandlers.Store(handlerIdentity(unique), true)
	return unique
}

func (r *Router) hasInlineRoutes() bool {
	return r.built.Load() && r.inlineHandlers != nil
}

func (r *Router) isInlineRoute(handler HandlerFunc) bool {
	if !r.hasInlineRoutes() {
		return false
	}
	_, inline := r.inlineHandlers.Load(handlerIdentity(handler))
	return inline
}

func (r *Router) lookupInline(method, path string, req *Request) (HandlerFunc, bool) {
	handler := r.Lookup(method, path, req)
	return handler, r.isInlineRoute(handler)
}

func (r *Router) demotedInline(id uintptr) (*inlineRoute, bool) {
	if r.inlineDemotedLive.Load() == 0 {
		return nil, false
	}
	st, ok := r.inlineDemoted.Load().Load(id)
	if !ok || !st.demoted.Load() {
		return nil, false
	}
	return st, true
}

func (r *Router) knownReplyBytes(id uintptr) int {
	routes := r.inlineDemoted.Load()
	if routes == nil || id == 0 {
		return 0
	}
	st, ok := routes.Load(id)
	if !ok {
		return 0
	}
	return int(st.replyBytes.Load())
}

func (r *Router) inlineRouteState(id uintptr) *inlineRoute {
	routes := r.inlineDemoted.Load()
	if routes == nil {
		r.inlineDemoted.CompareAndSwap(nil, alosmap.NewTyped[uintptr, *inlineRoute]())
		routes = r.inlineDemoted.Load()
	}
	if st, ok := routes.Load(id); ok {
		return st
	}
	st, _ := routes.LoadOrStore(id, &inlineRoute{})
	return st
}

func (r *Router) demoteInline(id uintptr, structural bool) {
	st := r.inlineRouteState(id)
	if !structural && !st.recordStall(turbo.UnixNano()) {
		return
	}
	r.markDemoted(st, structural)
}

func (r *Router) noteHandOff(id uintptr, structural bool, loops int32) {
	r.demoteInline(id, structural)
	if st := r.inlineRouteState(id); !structural && st.stalls.Load() >= trustStallsPerLoopMax*loops {
		st.trustAfter.Store(turbo.UnixNano() + int64(trustPauseAfterStalls))
	}
}

func (r *Router) observeHandedOff(id uintptr, elapsed time.Duration, exited bool) {
	if exited || elapsed >= inlineDemoteSlowRun {
		r.markDemoted(r.inlineRouteState(id), false)
	}
}

func (r *Router) markDemoted(st *inlineRoute, structural bool) {
	if structural {
		st.structural.Store(true)
	}
	st.fastRuns.Store(0)
	if st.demoted.CompareAndSwap(false, true) {
		st.demotions.Add(1)
		r.inlineDemotedLive.Add(1)
	}
}

func (r *Router) observeDemoted(st *inlineRoute, elapsed time.Duration) {
	if st.structural.Load() {
		return
	}
	if elapsed >= inlineSlowRun {
		st.fastRuns.Store(0)
		return
	}
	shift := min(st.demotions.Load()-1, inlineRepromoteMaxShift)
	if st.fastRuns.Add(1) < int64(inlineRepromoteRuns)<<max(shift, 0) {
		return
	}
	st.fastRuns.Store(0)
	if st.demoted.CompareAndSwap(true, false) {
		r.inlineDemotedLive.Add(-1)
	}
}
