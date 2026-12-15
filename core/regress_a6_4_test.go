//go:build linux && amd64

package core

import (
	"io"
	"net"
	"testing"
	"time"
)

func Test_GCR_a6_4_ControlStdlibTinyRcvbuf(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(make([]byte, 1<<20))
	}()
	raw, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.(*net.TCPConn).SetReadBuffer(4096)
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	n, err := io.Copy(io.Discard, io.LimitReader(raw, 1<<20))
	t.Logf("stdlib server, 4096 rcvbuf: got=%d err=%v elapsed=%v", n, err, time.Since(start))
}
