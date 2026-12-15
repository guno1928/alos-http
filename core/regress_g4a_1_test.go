//go:build linux && amd64

package core

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func g4aTunnelOrigin(t *testing.T, reset bool) *inloopOrigin {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("origin listen: %v", err)
	}
	o := &inloopOrigin{ln: ln}
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				for {
					line, rerr := br.ReadString('\n')
					if rerr != nil {
						c.Close()
						return
					}
					if line == "\r\n" {
						break
					}
				}
				io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				time.Sleep(100 * time.Millisecond)
				if reset {
					_ = c.(*net.TCPConn).SetLinger(0)
				}
				c.Close()
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return o
}

func g4aClientSeesTunnelClose(t *testing.T, reset bool) bool {
	o := g4aTunnelOrigin(t, reset)
	addr := startInloopProxy(t, DomainConfig{
		Domain:   "ws.test",
		Backends: []BackendConfig{{Addr: o.addr()}},
	}, nil)
	conn := doUpgrade(t, addr, "ws.test")
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 16)
	_, err := conn.Read(buf)
	return !(errors.Is(err, os.ErrDeadlineExceeded) || (err != nil && strings.Contains(err.Error(), "timeout")))
}

func Test_GCR_g4a_1_TunnelBackendEOFClosesClient(t *testing.T) {
	if !g4aClientSeesTunnelClose(t, false) {
		t.Fatalf("control: backend FIN did not close the client side of the tunnel")
	}
}

func Test_GCR_g4a_1_TunnelBackendResetClosesClient(t *testing.T) {
	if !g4aClientSeesTunnelClose(t, true) {
		t.Fatalf("backend RST on an established tunnel left the client connection open (no close within 1.5s)")
	}
}
