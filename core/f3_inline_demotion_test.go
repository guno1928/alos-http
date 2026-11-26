//go:build linux && amd64

package core

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const f3BriefStall = inlineDemoteSlowRun / 4

type f3App struct {
	entered chan struct{}
	release chan struct{}
	briefed atomic.Bool
}

func newF3App() *f3App {
	return &f3App{entered: make(chan struct{}, inlineDemoteStalls), release: make(chan struct{})}
}

func (a *f3App) routes(r *Router) {
	r.GET("/fast", func(req *Request, resp *Response) { resp.String("fast") })
	r.GET("/where", func(req *Request, resp *Response) { reportDispatchMode(resp, "w") })
	r.GET("/block", func(req *Request, resp *Response) {
		a.entered <- struct{}{}
		<-a.release
		resp.String("released")
	})
	r.GET("/brief", func(req *Request, resp *Response) {
		if a.briefed.CompareAndSwap(false, true) {
			turbo.Sleep(f3BriefStall)
			resp.String("brief")
			return
		}
		reportDispatchMode(resp, "brief")
	})
}

func (a *f3App) awaitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-a.entered:
	case <-turbo.After(inlineSafetyCeiling):
		t.Fatal("blocking handler never started")
	}
}

func f3Server(t *testing.T, useTLS bool, app *f3App) *testServer {
	t.Helper()
	return newTestServer(t, testServerOptions{TLS: useTLS, Routes: app.routes, Config: func(c *Config) { c.Listeners = 1 }})
}

func f3AssertInline(t *testing.T, c *inlineSafetyConn, path, want string) {
	t.Helper()
	if status, body := c.get(t, path); status != 200 || body != want {
		t.Fatalf("GET %s: %d %q, want 200 %q", path, status, body, want)
	}
}

func TestF3BlockedHandlerHandedOffThenDemotedOnEvidence(t *testing.T) {
	inlineSafetyModes(t, func(t *testing.T, useTLS bool) {
		app := newF3App()
		ts := f3Server(t, useTLS, app)
		router := ts.srv.Router
		fast := inlineSafetyDial(t, ts)
		f3AssertInline(t, fast, "/where", "inline:w")
		handoffs := inlineHandoffs.Load()
		done := make(chan string, inlineDemoteStalls)
		for i := 0; i < inlineDemoteStalls; i++ {
			blocked := inlineSafetyDial(t, ts)
			go func() { done <- blocked.fetchBody("/block") }()
			app.awaitEntered(t)
			start := turbo.Now()
			f3AssertInline(t, fast, "/fast", "fast")
			if took := turbo.Since(start); took > inlineSafetyFastMax {
				t.Fatalf("blocked request %d: /fast took %v (limit %v)", i, took, inlineSafetyFastMax)
			}
			if got := inlineHandoffs.Load() - handoffs; got < uint64(i+1) {
				t.Fatalf("blocked request %d: %d hand-offs, want at least %d", i, got, i+1)
			}
			if demoted := inlineSafetyDemoted(router, "/block"); demoted != (i+1 >= inlineDemoteStalls) {
				t.Fatalf("blocked request %d: demoted=%v after %d stalls (threshold %d)", i, demoted, i+1, inlineDemoteStalls)
			}
		}
		inlineSafetyAssertFast(t, func() (int, string) { return fast.get(t, "/fast") }, "fast")
		close(app.release)
		for i := 0; i < inlineDemoteStalls; i++ {
			if body := <-done; body != "released" {
				t.Fatalf("blocked request %d body %q", i, body)
			}
		}
		if !inlineSafetyDemoted(router, "/block") {
			t.Fatal("/block lost its demotion after release")
		}
		if inlineSafetyDemoted(router, "/fast") || inlineSafetyDemoted(router, "/where") {
			t.Fatal("a fast route was demoted")
		}
		f3AssertInline(t, fast, "/where", "inline:w")
	})
}

func TestF3BriefStallHandedOffButNotDemoted(t *testing.T) {
	inlineSafetyModes(t, func(t *testing.T, useTLS bool) {
		app := newF3App()
		ts := f3Server(t, useTLS, app)
		c := inlineSafetyDial(t, ts)
		handoffs := inlineHandoffs.Load()
		f3AssertInline(t, c, "/brief", "brief")
		if inlineHandoffs.Load() == handoffs {
			t.Fatalf("a %v inline stall was never handed off", f3BriefStall)
		}
		if inlineSafetyDemoted(ts.srv.Router, "/brief") {
			t.Fatal("one brief stall demoted a fast route")
		}
		f3AssertInline(t, c, "/brief", "inline:brief")
	})
}

func f3RouteID(r *Router) uintptr {
	return handlerIdentity(r.Lookup("GET", "/fast", &Request{}))
}

func f3Router() *Router {
	r := NewRouter()
	r.GET("/fast", func(req *Request, resp *Response) {})
	r.Build()
	return r
}

func f3Demoted(r *Router, id uintptr) bool {
	_, demoted := r.demotedInline(id)
	return demoted
}

func TestF3StallsBelowThresholdDoNotDemote(t *testing.T) {
	r := f3Router()
	id := f3RouteID(r)
	for i := 1; i < inlineDemoteStalls; i++ {
		r.demoteInline(id, false)
		if f3Demoted(r, id) {
			t.Fatalf("demoted after %d of %d stalls", i, inlineDemoteStalls)
		}
	}
	r.demoteInline(id, false)
	if !f3Demoted(r, id) {
		t.Fatalf("not demoted after %d stalls inside %v", inlineDemoteStalls, inlineDemoteStallWindow)
	}
}

func TestF3StallWindowExpiryResetsEvidence(t *testing.T) {
	r := f3Router()
	id := f3RouteID(r)
	st := r.inlineRouteState(id)
	for i := 1; i < inlineDemoteStalls; i++ {
		r.demoteInline(id, false)
	}
	st.stallStart.Add(-int64(inlineDemoteStallWindow + time.Millisecond))
	r.demoteInline(id, false)
	if f3Demoted(r, id) {
		t.Fatal("stalls from an expired window still counted toward demotion")
	}
	if got := st.stalls.Load(); got != 1 {
		t.Fatalf("stall count after window expiry = %d, want 1", got)
	}
}

func TestF3HandedOffRunDemotesOnlyWhenSlowOrExited(t *testing.T) {
	cases := []struct {
		name    string
		elapsed time.Duration
		exited  bool
		want    bool
	}{
		{"fast", inlineDemoteSlowRun - time.Millisecond, false, false},
		{"slow", inlineDemoteSlowRun, false, true},
		{"exited", 0, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := f3Router()
			id := f3RouteID(r)
			r.observeHandedOff(id, tc.elapsed, tc.exited)
			if got := f3Demoted(r, id); got != tc.want {
				t.Fatalf("demoted=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestF3StructuralHandOffDemotesImmediately(t *testing.T) {
	r := f3Router()
	id := f3RouteID(r)
	r.demoteInline(id, true)
	if _, demoted := r.demotedInline(id); !demoted {
		t.Fatal("structural hand-off did not demote")
	}
	if st := r.inlineRouteState(id); !st.structural.Load() {
		t.Fatal("structural flag not recorded")
	}
}
