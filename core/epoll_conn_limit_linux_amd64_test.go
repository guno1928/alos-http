//go:build linux && amd64

package core

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

func startConnLimitServer(t *testing.T, maxConns int64) string {
	t.Helper()
	previous := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	addr := freeLoopbackAddr(t)
	srv := New(Config{Addr: addr, PlainHTTP: true, MaxConns: maxConns, MaxConnsPerIP: -1, IdleTimeout: time.Minute})
	srv.Router.GET("/", func(req *Request, resp *Response) { resp.Status(200).String("ok") })
	srv.Router.GET("/slow", func(req *Request, resp *Response) {
		turbo.Sleep(1800 * time.Millisecond)
		resp.Status(200).String("slow")
	})
	srv.Router.GET("/ws", func(req *Request, resp *Response) {
		ServeWebSocket(req, resp, func(ws *WSConn) {
			defer ws.Close()
			for {
				op, msg, err := ws.ReadMessage()
				if err != nil || ws.WriteMessage(op, msg) != nil {
					return
				}
			}
		})
	})
	go srv.ListenAndServe()
	t.Cleanup(func() { stopServer(srv) })
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("server did not start")
	return ""
}

func dialAndAsk(t *testing.T, addr, path, extra string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(6 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\n%s\r\n", path, extra)
	return c
}

func readSome(c net.Conn) (string, error) {
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	return string(buf[:n]), err
}

func TestFullConnLimitMakesRoomForNewVisitors(t *testing.T) {
	const maxConns = 40
	addr := startConnLimitServer(t, maxConns)
	time.Sleep(150 * time.Millisecond)
	const upgrade = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	ws := dialAndAsk(t, addr, "/ws", upgrade)
	if got, err := readSome(ws); err != nil || !strings.HasPrefix(got, "HTTP/1.1 101") {
		t.Fatalf("websocket did not open: %q %v", got, err)
	}
	for range maxConns - 2 {
		if _, err := readSome(dialAndAsk(t, addr, "/", "")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	busy := dialAndAsk(t, addr, "/slow", "")
	time.Sleep(30 * time.Millisecond)

	for i := range 3 * maxConns / 4 {
		if _, err := readSome(dialAndAsk(t, addr, "/", "")); err != nil {
			t.Fatalf("new visitor %d was turned away while idle connections held the slots: %v", i, err)
		}
	}
	if got, err := readSome(busy); err != nil || len(got) == 0 {
		t.Fatalf("a request in progress was cut to make room: %v", err)
	}
	ws.Write([]byte{0x81, 0x82, 0, 0, 0, 0, 'h', 'i'})
	if got, err := readSome(ws); err != nil || got != "\x81\x02hi" {
		t.Fatalf("an open websocket was cut to make room: %q %v", got, err)
	}
}

func TestFullConnLimitStillRefusesWhenEveryoneIsActive(t *testing.T) {
	const maxConns = 10
	addr := startConnLimitServer(t, maxConns)
	time.Sleep(150 * time.Millisecond)
	for range maxConns {
		if _, err := readSome(dialAndAsk(t, addr, "/", "")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readSome(dialAndAsk(t, addr, "/", "")); err == nil {
		t.Fatal("a connection above the limit was served although nobody had been idle for long")
	}
}

func evictionWorker(conns, workers int) *epollWorker {
	now := turbo.UnixNano()
	w := &epollWorker{idleTO: int64(time.Minute), conns: make([]*epollConn, conns*workers)}
	backing := make([]epollConn, conns)
	for i := range backing {
		c := &backing[i]
		c.fd = i * workers
		c.protocol = plainConnProtoH1
		c.acceptedAt = now - int64(50*time.Second)
		c.deadline = now + int64(time.Duration(10+i%49)*time.Second)
		w.conns[c.fd] = c
	}
	return w
}

func BenchmarkFindIdleConn(b *testing.B) {
	for _, conns := range []int{1, 500, 1000, 5000, 100000} {
		w := evictionWorker(conns, 4)
		b.Run(fmt.Sprintf("sample/%d", conns), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				w.longestIdleSample(turbo.UnixNano())
			}
		})
		b.Run(fmt.Sprintf("fullscan/%d", conns), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				now, longest := turbo.UnixNano(), int64(0)
				var victim *epollConn
				for _, c := range w.conns {
					if c != nil && c.fd >= 0 {
						if idle := w.evictableFor(c, now); idle > longest {
							victim, longest = c, idle
						}
					}
				}
				_ = victim
			}
		})
		type node struct{ prev, next *node }
		b.Run(fmt.Sprintf("lru-touch-every-request/%d", conns), func(b *testing.B) {
			nodes := make([]node, conns)
			head := &node{}
			head.prev, head.next = head, head
			link := func(n *node) { n.prev, n.next = head.prev, head; head.prev.next = n; head.prev = n }
			for i := range nodes {
				link(&nodes[i])
			}
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				n := &nodes[i*7919%conns]
				i++
				n.prev.next, n.next.prev = n.next, n.prev
				link(n)
			}
		})
	}
}

func TestH2SlowVisitorWithBigPageIsNotCut(t *testing.T) {
	addr := freeLoopbackAddr(t)
	srv := New(Config{Addr: addr, HTTPAddr: "-", MaxConnsPerIP: -1})
	image := make([]byte, 400<<10)
	srv.Router.GET("/image", func(req *Request, resp *Response) { resp.Status(200).BytesNoCopy(image) })
	go srv.ListenAndServeTLS()
	t.Cleanup(func() { stopServer(srv) })
	var conn net.Conn
	var err error
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(15 * time.Millisecond) {
		if conn, err = net.Dial("tcp", addr); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(&pacedConn{Conn: conn, bytesPerSecond: 60 << 20}, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: []string{"h2"}})
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	const images = 60
	const requestBlock = "\x82\x87\x41\x01x\x04\x06/image"
	out := []byte(http2ClientHelloFrames(6<<20, 15<<20))
	for i := range images {
		out = append(out, 0, 0, byte(len(requestBlock)), byte(H2FrameHeaders), 0x5, 0, 0, 0, byte(2*i+1))
		out = append(out, requestBlock...)
	}
	if _, err := c.Write(out); err != nil {
		t.Fatal(err)
	}
	received := 0
	for finished := 0; finished < images; {
		var head [9]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			t.Fatalf("connection cut after %d of %d images (%d bytes): %v", finished, images, received, err)
		}
		n := int(head[0])<<16 | int(head[1])<<8 | int(head[2])
		if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
			t.Fatalf("connection cut after %d of %d images (%d bytes): %v", finished, images, received, err)
		}
		if head[3] != byte(H2FrameData) {
			continue
		}
		received += n
		if head[4]&1 != 0 {
			finished++
		}
		if n > 0 {
			c.Write([]byte{0, 0, 4, byte(H2FrameWindowUpdate), 0, 0, 0, 0, 0, 0, byte(n >> 16), byte(n >> 8), byte(n)})
		}
	}
	if received != images*len(image) {
		t.Fatalf("received %d bytes, want %d", received, images*len(image))
	}
}

func http2ClientHelloFrames(streamWindow, connWindow uint32) string {
	be := func(v uint32) string { return string([]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}) }
	return "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04" + be(streamWindow) + "\x00\x00\x04\x08\x00\x00\x00\x00\x00" + be(connWindow)
}

type pacedConn struct {
	net.Conn
	bytesPerSecond int
}

func (p *pacedConn) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b[:min(len(b), 16<<10)])
	time.Sleep(time.Duration(n) * time.Second / time.Duration(p.bytesPerSecond))
	return n, err
}
