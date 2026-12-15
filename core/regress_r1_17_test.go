//go:build linux && amd64

package core

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/guno1928/turbo"
)

func writerState(sw *epollH1StreamWriter) string {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return fmt.Sprintf("sw=%p gen=%d headerReady=%v ended=%v finished=%v handlerDone=%v pumpQueued=%v err=%v pending=%d", sw, sw.gen, sw.headerReady, sw.ended, sw.finished, sw.handlerDone, sw.pumpQueued, sw.err, len(sw.pending)-sw.pendingOff)
}

func Test_GCR_r1_17_DiagnoseVictimAfterAttackerBugRequest(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	var bugDone atomic.Bool
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/bug", func(req *Request, resp *Response) {
			c := req.swFactory.(*epollConn)
			sw := resp.EnsureStreamWriter().(*epollH1StreamWriter)
			_ = sw.Flush()
			turbo.Sleep(50 * 1e6)
			t.Logf("bug handler: conn=%p fd=%d h1Stream==sw:%v streamed=%v | %s", c, c.fd, c.h1Stream == sw, resp.IsStreamed(), writerState(sw))
			bugDone.Store(true)
		})
		r.GET("/victim", func(req *Request, resp *Response) {
			c := req.swFactory.(*epollConn)
			t.Logf("victim handler entry: conn=%p fd=%d gen=%d dispGen=%d h1Stream=%p dispatching=%v closeAfter=%v outComplete=%v", c, c.fd, c.generation, c.h1DispatchGen, c.h1Stream, c.dispatching, c.closeAfter, c.h1OutComplete)
			sw := resp.EnsureStreamWriter().(*epollH1StreamWriter)
			t.Logf("victim got %s", writerState(sw))
			err := sw.WriteHeader(200, [][2]string{{"Content-Length", "5"}}, "text/plain")
			err2 := sw.WriteChunk([]byte("hello"))
			err3 := sw.Close()
			t.Logf("victim writes: %v %v %v | %s", err, err2, err3, writerState(sw))
		})
	}})
	attacker := ts.dial(t)
	_, _ = attacker.Write([]byte("GET /bug HTTP/1.1\r\nHost: h\r\n\r\n"))
	waitFor(t, 2*harnessIOTimeout, bugDone.Load)
	turbo.Sleep(50 * 1e6)
	_ = attacker.Close()
	turbo.Sleep(100 * 1e6)
	resp, _ := ts.rawH1(t, "GET /victim HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	t.Logf("victim status %d", resp.StatusCode)
}
