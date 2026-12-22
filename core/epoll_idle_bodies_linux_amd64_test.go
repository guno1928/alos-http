//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	idleBodiesConns         = 64
	idleBodiesUpload        = 16 << 10
	idleBodiesReply         = 24 << 10
	idleBodiesSweptFraction = 2
	idleBodiesPoll          = 150 * time.Millisecond
	idleBodiesCeiling       = 4 * time.Second
	idleBodiesTestFD        = 3
	idleBodiesSmall         = 1 << 10
)

func idleBodiesWorker() (*epollWorker, *epollConn) {
	w := &epollWorker{idleTO: int64(limitDefaultIdleTimeout), readTO: int64(limitDefaultIdleTimeout), handlers: newHandlerPool(1)}
	c := &epollConn{fd: idleBodiesTestFD, worker: w}
	w.conns = make([]*epollConn, idleBodiesTestFD+1)
	w.conns[idleBodiesTestFD] = c
	return w, c
}

func idleBodiesArm(c *epollConn, idleFor time.Duration, respCap, reqCap int) {
	c.deadline = turbo.UnixNano() + int64(limitDefaultIdleTimeout) - int64(idleFor)
	c.resp.body = make([]byte, 0, respCap)
	c.reqBodyCopy = make([]byte, reqCap)
	c.req.Body = c.reqBodyCopy
}

func TestIdleSweepReleasesKeptBodies(t *testing.T) {
	sweep := time.Duration(epollSweepIntervalMs) * time.Millisecond
	cases := []struct {
		name     string
		idleFor  time.Duration
		respCap  int
		reqCap   int
		prepare  func(c *epollConn)
		released bool
	}{
		{name: "idle-large-bodies", idleFor: 2 * sweep, respCap: idleBodiesReply, reqCap: idleBodiesUpload, released: true},
		{name: "idle-large-request-only", idleFor: 2 * sweep, respCap: 0, reqCap: idleBodiesUpload, released: true},
		{name: "recently-idle", idleFor: 0, respCap: idleBodiesReply, reqCap: idleBodiesUpload},
		{name: "small-bodies", idleFor: 2 * sweep, respCap: idleBodiesSmall, reqCap: idleBodiesSmall},
		{name: "dispatching", idleFor: 2 * sweep, respCap: idleBodiesReply, reqCap: idleBodiesUpload, prepare: func(c *epollConn) { c.dispatching = true }},
		{name: "in-flight", idleFor: 2 * sweep, respCap: idleBodiesReply, reqCap: idleBodiesUpload, prepare: func(c *epollConn) { c.inFlight = 1 }},
		{name: "unsent-output", idleFor: 2 * sweep, respCap: idleBodiesReply, reqCap: idleBodiesUpload, prepare: func(c *epollConn) { c.writeBuf = []byte("pending") }},
		{name: "websocket", idleFor: 2 * sweep, respCap: idleBodiesReply, reqCap: idleBodiesUpload, prepare: func(c *epollConn) { c.ws = &wsLoopConn{} }},
		{name: "closing", idleFor: 2 * sweep, respCap: idleBodiesReply, reqCap: idleBodiesUpload, prepare: func(c *epollConn) { c.closeAfter = true }},
	}
	for _, tc := range cases {
		w, c := idleBodiesWorker()
		idleBodiesArm(c, tc.idleFor, tc.respCap, tc.reqCap)
		if tc.prepare != nil {
			tc.prepare(c)
		}
		w.sweepDeadlines()
		if c.fd != idleBodiesTestFD {
			t.Fatalf("%s: the sweep closed the connection", tc.name)
		}
		gone := cap(c.resp.body) == 0 && cap(c.reqBodyCopy) == 0 && c.req.Body == nil
		if tc.released && !gone {
			t.Fatalf("%s: kept resp.body cap %d, reqBodyCopy cap %d", tc.name, cap(c.resp.body), cap(c.reqBodyCopy))
		}
		if !tc.released && (cap(c.resp.body) != tc.respCap || cap(c.reqBodyCopy) != tc.reqCap || len(c.req.Body) != tc.reqCap) {
			t.Fatalf("%s: bodies were released or changed", tc.name)
		}
	}
}

func TestIdleSweepReturnsKeptBodiesToHeap(t *testing.T) {
	reply := strings.Repeat("r", idleBodiesReply)
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.POST("/upload", func(req *Request, resp *Response) {
			if len(req.Body) != idleBodiesUpload {
				resp.Status(400).String("short body")
				return
			}
			resp.Status(200).Bytes([]byte(reply))
		})
	}})
	upload := strings.Repeat("u", idleBodiesUpload)
	request := "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: " + strconv.Itoa(len(upload)) + "\r\n\r\n" + upload
	before := tlsEpollFixHeapInUse()
	for i := 0; i < idleBodiesConns; i++ {
		c := ts.dial(t)
		_ = c.SetDeadline(wallDeadline(idleBodiesCeiling + harnessIOTimeout))
		if _, err := io.WriteString(c, request); err != nil {
			t.Fatal(err)
		}
		if resp, got := readH1Response(t, bufio.NewReader(c), "POST"); resp.StatusCode != 200 || len(got) != idleBodiesReply {
			t.Fatalf("upload %d answered %d with %d bytes", i, resp.StatusCode, len(got))
		}
	}
	upload, request = "", ""
	held := int64(tlsEpollFixHeapInUse()) - int64(before)
	kept := int64(idleBodiesConns) * (idleBodiesUpload + idleBodiesReply)
	t.Logf("idle conns hold %d KiB right after their requests", held>>10)
	deadline := turbo.UnixNano() + int64(idleBodiesCeiling)
	for {
		now := int64(tlsEpollFixHeapInUse()) - int64(before)
		if now <= held-kept/idleBodiesSweptFraction {
			t.Logf("after the sweep they hold %d KiB", now>>10)
			return
		}
		if turbo.UnixNano() > deadline {
			t.Fatalf("%d idle conns still hold %d KiB after %v; the sweep should drop about %d KiB of kept bodies", idleBodiesConns, now>>10, idleBodiesCeiling, kept>>10)
		}
		turbo.Sleep(idleBodiesPoll)
	}
}
