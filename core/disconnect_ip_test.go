//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	disconnectLoopback    = "127.0.0.1"
	disconnectKeepAlive   = "GET /ok HTTP/1.1\r\nHost: harness.test\r\n\r\n"
	disconnectWSUpgrade   = "GET /ws HTTP/1.1\r\nHost: harness.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	disconnectWSEvUpgrade = "GET /wsev HTTP/1.1\r\nHost: harness.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
)

func disconnectRoutes(entered *atomic.Int64, releaseSlow <-chan struct{}) func(*Router) {
	return func(r *Router) {
		r.GET("/ok", func(req *Request, resp *Response) { resp.Status(200).String("ok") })
		r.GET("/slow", func(req *Request, resp *Response) {
			entered.Add(1)
			<-releaseSlow
			resp.Status(200).String("slow")
		})
		r.GET("/cancel", func(req *Request, resp *Response) {
			entered.Add(1)
			<-req.Context().Done()
			resp.Status(200).String("cancelled")
		})
		r.GET("/ws", func(req *Request, resp *Response) {
			ws := UpgradeWebSocket(req, resp)
			if ws == nil {
				return
			}
			go func() {
				defer ws.Close()
				for {
					if _, _, err := ws.ReadMessage(); err != nil {
						return
					}
				}
			}()
		})
		r.GET("/wsev", func(req *Request, resp *Response) {
			ServeWebSocketEvents(req, resp, WSUpgradeOptions{}, WSEventHandler{
				OnMessage: func(ws *WSConn, op byte, msg []byte) {},
			})
		})
	}
}

func awaitConns(t *testing.T, srv *Server, want int64) {
	t.Helper()
	proxyFixEventually(t, "active connection count settles", func() bool { return srv.activeConns.Load() == want })
}

func expectPeerClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(wallDeadline(harnessIOTimeout))
	if _, err := io.Copy(io.Discard, c); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("connection still open after DisconnectIP")
		}
	}
}

func TestDisconnectIPRejectsInvalidAndSparesOtherPeers(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: disconnectRoutes(new(atomic.Int64), nil)})
	c := ts.dial(t)
	br := bufio.NewReader(c)
	if _, err := io.WriteString(c, disconnectKeepAlive); err != nil {
		t.Fatal(err)
	}
	readH1Response(t, br, "GET")
	if ts.srv.DisconnectIP("not-an-ip") {
		t.Fatal("DisconnectIP accepted an invalid address")
	}
	for _, other := range []string{"10.9.9.9", "127.0.0.2", "::1", "2001:db8::1"} {
		if !ts.srv.DisconnectIP(other) {
			t.Fatalf("DisconnectIP rejected %s", other)
		}
	}
	if _, err := io.WriteString(c, disconnectKeepAlive); err != nil {
		t.Fatal(err)
	}
	if resp, _ := readH1Response(t, br, "GET"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d after disconnecting unrelated peers", resp.StatusCode)
	}
	awaitConns(t, ts.srv, 1)
}

func TestDisconnectIPClosesEveryTransport(t *testing.T) {
	const peers = 6
	cases := []struct {
		name    string
		tls     bool
		prepare func(t *testing.T, ts *testServer, c net.Conn)
	}{
		{"plain idle after handshake", false, nil},
		{"plain keep-alive", false, func(t *testing.T, ts *testServer, c net.Conn) {
			_, _ = io.WriteString(c, disconnectKeepAlive)
			readH1Response(t, bufio.NewReader(c), "GET")
		}},
		{"plain partial header", false, func(t *testing.T, ts *testServer, c net.Conn) {
			_, _ = io.WriteString(c, "GET /ok HTTP/1.1\r\nHost: harness.test\r\nX-Pad: ")
		}},
		{"tls keep-alive", true, func(t *testing.T, ts *testServer, c net.Conn) {
			_, _ = io.WriteString(c, disconnectKeepAlive)
			readH1Response(t, bufio.NewReader(c), "GET")
		}},
		{"tls idle after handshake", true, nil},
		{"websocket hijacked", false, func(t *testing.T, ts *testServer, c net.Conn) {
			_, _ = io.WriteString(c, disconnectWSUpgrade)
			readH1Response(t, bufio.NewReader(c), "GET")
		}},
		{"websocket hijacked over tls", true, func(t *testing.T, ts *testServer, c net.Conn) {
			_, _ = io.WriteString(c, disconnectWSUpgrade)
			readH1Response(t, bufio.NewReader(c), "GET")
		}},
		{"websocket event loop", false, func(t *testing.T, ts *testServer, c net.Conn) {
			_, _ = io.WriteString(c, disconnectWSEvUpgrade)
			readH1Response(t, bufio.NewReader(c), "GET")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := newTestServer(t, testServerOptions{
				TLS:    tc.tls,
				Config: func(cfg *Config) { cfg.Listeners = 4 },
				Routes: disconnectRoutes(new(atomic.Int64), nil),
			})
			conns := make([]net.Conn, peers)
			for i := range conns {
				conns[i] = ts.dial(t)
				if tc.prepare != nil {
					tc.prepare(t, ts, conns[i])
				}
			}
			awaitConns(t, ts.srv, peers)
			if !ts.srv.DisconnectIP(disconnectLoopback) {
				t.Fatal("DisconnectIP rejected the loopback address")
			}
			awaitConns(t, ts.srv, 0)
			for _, c := range conns {
				expectPeerClosed(t, c)
			}
			fresh := ts.dial(t)
			_, _ = io.WriteString(fresh, disconnectKeepAlive)
			if resp, _ := readH1Response(t, bufio.NewReader(fresh), "GET"); resp.StatusCode != http.StatusOK {
				t.Fatalf("new connection after DisconnectIP: status=%d", resp.StatusCode)
			}
		})
	}
}

func TestDisconnectIPClosesHTTP2(t *testing.T) {
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: disconnectRoutes(new(atomic.Int64), nil)})
	client := ts.client(t, "h2")
	resp, err := client.Get(ts.url("/ok"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("proto=%s want HTTP/2", resp.Proto)
	}
	awaitConns(t, ts.srv, 1)
	ts.srv.DisconnectIP(disconnectLoopback)
	awaitConns(t, ts.srv, 0)
}

func TestDisconnectIPCancelsInFlightHandlers(t *testing.T) {
	var entered atomic.Int64
	ts := newTestServer(t, testServerOptions{Routes: disconnectRoutes(&entered, nil)})
	const peers = 4
	conns := make([]net.Conn, peers)
	for i := range conns {
		conns[i] = ts.dial(t)
		_, _ = io.WriteString(conns[i], "GET /cancel HTTP/1.1\r\nHost: harness.test\r\n\r\n")
	}
	proxyFixEventually(t, "handlers entered", func() bool { return entered.Load() == peers })
	ts.srv.DisconnectIP(disconnectLoopback)
	awaitConns(t, ts.srv, 0)
	for _, c := range conns {
		expectPeerClosed(t, c)
	}
}

func TestDisconnectIPReleasesSlotOnceBlockedHandlerReturns(t *testing.T) {
	var entered atomic.Int64
	releaseSlow := make(chan struct{})
	ts := newTestServer(t, testServerOptions{Routes: disconnectRoutes(&entered, releaseSlow)})
	c := ts.dial(t)
	_, _ = io.WriteString(c, "GET /slow HTTP/1.1\r\nHost: harness.test\r\n\r\n")
	proxyFixEventually(t, "handler entered", func() bool { return entered.Load() == 1 })
	ts.srv.DisconnectIP(disconnectLoopback)
	expectPeerClosed(t, c)
	close(releaseSlow)
	awaitConns(t, ts.srv, 0)
}

func peerIndexSizes(t *testing.T, srv *Server) int {
	t.Helper()
	srv.wakersMu.Lock()
	var workers []*epollWorker
	for waker := range srv.wakers {
		if w, ok := waker.(*epollWorker); ok {
			workers = append(workers, w)
		}
	}
	srv.wakersMu.Unlock()
	var total atomic.Int64
	var wg sync.WaitGroup
	for _, w := range workers {
		wg.Add(1)
		w.postTask(func(w *epollWorker) {
			total.Add(int64(len(w.peers)))
			wg.Done()
		})
	}
	wg.Wait()
	return int(total.Load())
}

func TestDisconnectIPUnderConnectionChurn(t *testing.T) {
	ts := newTestServer(t, testServerOptions{
		Config: func(cfg *Config) { cfg.Listeners = 4 },
		Routes: disconnectRoutes(new(atomic.Int64), nil),
	})
	const dialers = 8
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range dialers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := net.DialTimeout("tcp4", ts.addr, harnessIOTimeout)
				if err != nil {
					continue
				}
				_ = c.SetDeadline(wallDeadline(harnessIOTimeout))
				_, _ = io.WriteString(c, disconnectKeepAlive)
				_, _ = c.Read(make([]byte, 256))
				_ = c.Close()
			}
		}()
	}
	deadline := time.Now().Add(450 * time.Millisecond)
	for time.Now().Before(deadline) {
		ts.srv.DisconnectIP(disconnectLoopback)
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()
	ts.srv.DisconnectIP(disconnectLoopback)
	awaitConns(t, ts.srv, 0)
	if left := peerIndexSizes(t, ts.srv); left != 0 {
		t.Fatalf("peer index still holds %d addresses with no connections open", left)
	}
	fresh := ts.dial(t)
	_, _ = io.WriteString(fresh, disconnectKeepAlive)
	if resp, _ := readH1Response(t, bufio.NewReader(fresh), "GET"); resp.StatusCode != http.StatusOK {
		t.Fatalf("server unhealthy after churn: status=%d", resp.StatusCode)
	}
}

func TestPeerIndexLinkUnlink(t *testing.T) {
	const ipA, ipB = uint32(0x01020304), uint32(0x05060708)
	w := &epollWorker{}
	a := []*epollConn{{}, {}, {}}
	for _, c := range a {
		w.linkPeer(c, ipA)
	}
	b := &epollConn{}
	w.linkPeer(b, ipB)
	unrouted := &epollConn{}
	w.linkPeer(unrouted, 0)
	if unrouted.peerLinked || len(w.peers) != 2 {
		t.Fatalf("zero address was indexed: linked=%v peers=%d", unrouted.peerLinked, len(w.peers))
	}

	chain := func(ip uint32) (n int) {
		var prev *epollConn
		for c := w.peers[ip]; c != nil; c = c.peerNext {
			if c.peerPrev != prev || c.peerIP != ip || !c.peerLinked {
				t.Fatalf("broken chain for %#x at position %d", ip, n)
			}
			prev = c
			n++
		}
		return n
	}
	if chain(ipA) != 3 || chain(ipB) != 1 {
		t.Fatalf("chains a=%d b=%d want 3 and 1", chain(ipA), chain(ipB))
	}
	w.unlinkPeer(a[1])
	w.unlinkPeer(a[1])
	if chain(ipA) != 2 {
		t.Fatalf("middle unlink left %d", chain(ipA))
	}
	w.unlinkPeer(a[2])
	if chain(ipA) != 1 || w.peers[ipA] != a[0] {
		t.Fatalf("head unlink left %d", chain(ipA))
	}
	w.unlinkPeer(a[0])
	if _, ok := w.peers[ipA]; ok || chain(ipB) != 1 {
		t.Fatal("emptied address stayed in the index or disturbed its neighbour")
	}
	w.unlinkPeer(b)
	if len(w.peers) != 0 {
		t.Fatalf("index holds %d addresses after all unlinks", len(w.peers))
	}
}

func BenchmarkPeerIndexLinkUnlink(b *testing.B) {
	w := &epollWorker{}
	c := &epollConn{}
	ip := uint32(0x0a000001)
	for b.Loop() {
		w.linkPeer(c, ip)
		w.unlinkPeer(c)
		ip++
	}
}

func BenchmarkPeerIndexMiss(b *testing.B) {
	const population = 40_000
	w := &epollWorker{}
	for i := range uint32(population) {
		w.linkPeer(&epollConn{}, 0x0a000001+i)
	}
	for b.Loop() {
		w.closePeer(0xc0a80001)
	}
}

func BenchmarkConnTableScanBaseline(b *testing.B) {
	const tableSlots, population = 1_200_000, 40_000
	conns := make([]*epollConn, tableSlots)
	for i := range population {
		conns[i*(tableSlots/population)] = &epollConn{fd: i, remoteAddr: "10.0.0.1:40000"}
	}
	matched := 0
	for b.Loop() {
		for _, c := range conns {
			if c != nil && c.fd >= 0 && len(c.remoteAddr) > 11 && c.remoteAddr[:11] == "192.168.0.1" {
				matched++
			}
		}
	}
	_ = matched
}
