//go:build linux && amd64

package core

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func startConnOrigin(t *testing.T, serve func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return ln.Addr().String()
}

func TestProxyRetriesOnFreshConnectionWhenPoolIsStale(t *testing.T) {
	const warmConns = 8
	var warming sync.WaitGroup
	warming.Add(warmConns)
	origin := startConnOrigin(t, func(conn net.Conn) {
		defer conn.Close()
		br := bufio.NewReader(conn)
		for served := 0; ; served++ {
			req, err := http.ReadRequest(br)
			if err != nil || served > 0 {
				return
			}
			if req.URL.Path == "/warm" {
				warming.Done()
				warming.Wait()
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	})
	addr := fpFixStartProxy(t, origin, nil)
	get := func(path string) {
		status, body, err := fpFixGet(addr, "origin.test", path)
		if err != nil || status != 200 || body != "ok" {
			t.Errorf("%s: status %d body %q err %v", path, status, body, err)
		}
	}
	var clients sync.WaitGroup
	for range warmConns {
		clients.Go(func() { get("/warm") })
	}
	clients.Wait()
	for range warmConns {
		get("/again")
	}
}

func TestProxyCacheStoresChunkedReplies(t *testing.T) {
	const size = 300 << 10
	want := patternBytes(size)
	writeChunks := func(conn net.Conn, body []byte) {
		for len(body) > 0 {
			n := min(len(body), 10_000)
			fmt.Fprintf(conn, "%x\r\n%s\r\n", n, body[:n])
			body = body[n:]
		}
	}
	const head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
	replies := map[string]struct {
		cached bool
		write  func(conn net.Conn)
	}{
		"/chunked": {true, func(conn net.Conn) {
			_, _ = io.WriteString(conn, head+"Transfer-Encoding: chunked\r\n\r\n")
			writeChunks(conn, want)
			_, _ = io.WriteString(conn, "0\r\n\r\n")
		}},
		"/cookie": {false, func(conn net.Conn) {
			_, _ = io.WriteString(conn, head+"Set-Cookie: a=b\r\nTransfer-Encoding: chunked\r\n\r\n")
			writeChunks(conn, want)
			_, _ = io.WriteString(conn, "0\r\n\r\n")
		}},
		"/large": {false, func(conn net.Conn) {
			_, _ = io.WriteString(conn, head+"Transfer-Encoding: chunked\r\n\r\n")
			writeChunks(conn, make([]byte, 5<<20))
			_, _ = io.WriteString(conn, "0\r\n\r\n")
		}},
		"/truncated": {false, func(conn net.Conn) {
			_, _ = io.WriteString(conn, head+"Transfer-Encoding: chunked\r\n\r\n")
			writeChunks(conn, want)
			conn.Close()
		}},
		"/until-close": {false, func(conn net.Conn) {
			_, _ = io.WriteString(conn, head+"\r\n")
			_, _ = conn.Write(want)
			conn.Close()
		}},
	}
	var hits sync.Map
	origin := startConnOrigin(t, func(conn net.Conn) {
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			count, _ := hits.LoadOrStore(req.URL.Path, new(atomic.Int64))
			count.(*atomic.Int64).Add(1)
			replies[req.URL.Path].write(conn)
		}
	})
	var engine *ProxyEngine
	addr := fpFixStartProxy(t, origin, func(pe *ProxyEngine) {
		engine = pe
		pe.replaceCache(DefaultProxyCacheConfig())
	})
	const rounds = 4
	for path, reply := range replies {
		for range rounds {
			_, body, err := fpFixGet(addr, "origin.test", path)
			if path == "/truncated" {
				if err == nil {
					t.Fatalf("%s: truncated reply reached the client as complete", path)
				}
				continue
			}
			if err != nil || (path != "/large" && body != string(want)) {
				t.Fatalf("%s: %d bytes err %v", path, len(body), err)
			}
		}
		count, _ := hits.Load(path)
		wantHits := int64(rounds)
		if reply.cached {
			wantHits = 1
		}
		if got := count.(*atomic.Int64).Load(); got != wantHits {
			t.Errorf("%s: origin saw %d requests, want %d", path, got, wantHits)
		}
	}
	if held := engine.captured.Load(); held != 0 {
		t.Fatalf("%d captured bytes never released", held)
	}
}

func TestProxyReleasesOriginSoonAfterClientLeaves(t *testing.T) {
	for _, half := range []bool{false, true} {
		t.Run("halfClose="+strconv.FormatBool(half), func(t *testing.T) {
			arrived, released := make(chan struct{}), make(chan struct{})
			origin := startConnOrigin(t, func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				close(arrived)
				if half {
					time.Sleep(300 * time.Millisecond)
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				}
				_, _ = br.ReadByte()
				close(released)
			})
			addr := fpFixStartProxy(t, origin, nil)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "GET /slow HTTP/1.1\r\nHost: origin.test\r\n\r\n")
			<-arrived
			if half {
				_ = conn.(*net.TCPConn).CloseWrite()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil || resp.StatusCode != 200 {
					t.Fatalf("half-closed client got %v err %v", resp, err)
				}
				return
			}
			conn.Close()
			select {
			case <-released:
			case <-time.After(6 * time.Second):
				t.Fatal("origin connection still held 6 s after the client left")
			}
		})
	}
}

func TestProxyH2RelayFollowsClient(t *testing.T) {
	const stallWindow = 300 * time.Millisecond
	leave := map[string]func(t *testing.T, c *proxyFixH2Conn){
		"reset": func(t *testing.T, c *proxyFixH2Conn) {
			frame := appendH2RSTStreamFrame(nil, 1, H2ErrCancel)
			frame = appendH2RSTStreamFrame(frame, 3, H2ErrCancel)
			if _, err := c.Write(frame); err != nil {
				t.Fatal(err)
			}
		},
		"close": func(t *testing.T, c *proxyFixH2Conn) { _ = c.Close() },
	}
	for name, goAway := range leave {
		t.Run(name, func(t *testing.T) {
			var sent, open atomic.Int64
			origin := startConnOrigin(t, func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				open.Add(1)
				defer open.Add(-1)
				if req.URL.Path == "/silent" {
					_, _ = br.ReadByte()
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n")
				chunk := make([]byte, 64<<10)
				for err == nil {
					var n int
					n, err = conn.Write(chunk)
					sent.Add(int64(n))
				}
			})
			addr := fpFixStartProxy(t, origin, nil)
			c := proxyFixH2cDial(t, addr)
			defer c.Close()
			requests := append(proxyFixH2Request(1, "GET", "origin.test", "/endless"), proxyFixH2Request(3, "GET", "origin.test", "/silent")...)
			if _, err := c.Write(requests); err != nil {
				t.Fatal(err)
			}
			proxyFixEventually(t, "both requests at the origin", func() bool { return open.Load() == 2 })
			proxyFixEventually(t, "origin paused for the stalled client", func() bool {
				before := sent.Load()
				time.Sleep(stallWindow)
				return before > 0 && sent.Load() == before
			})
			goAway(t, c)
			proxyFixEventually(t, "origin connections released", func() bool { return open.Load() == 0 })
		})
	}
}
