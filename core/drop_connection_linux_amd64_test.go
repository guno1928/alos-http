//go:build linux && amd64

package core

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

const (
	dropPath = "/drop"
	keepPath = "/keep"
)

func startDropServer(t *testing.T) string {
	t.Helper()
	addr := reserveLocalAddr(t)
	srv := New(Config{
		Addr:          addr,
		PlainHTTP:     true,
		HTTPAddr:      "-",
		LogRequests:   false,
		MaxConnsPerIP: -1,
	})
	srv.Router.GET(dropPath, func(_ *Request, resp *Response) {
		resp.Status(429).String("must never be sent")
		resp.DropConnection()
	})
	srv.Router.GET(keepPath, func(_ *Request, resp *Response) { resp.String("kept") })
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	waitForPort(t, addr)
	return addr
}

func dialDrop(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	return conn
}

func requireClosedWithNothingSent(t *testing.T, r io.Reader) {
	t.Helper()
	rest, err := io.ReadAll(r)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("connection was left open; read %d bytes before the deadline", len(rest))
	}
	if len(rest) != 0 {
		t.Fatalf("a dropped request still sent %d bytes: %q", len(rest), rest)
	}
}

func TestH1DropConnectionClosesWithoutResponse(t *testing.T) {
	addr := startDropServer(t)
	conn := dialDrop(t, addr)
	br := bufio.NewReader(conn)
	if _, err := conn.Write([]byte("GET " + keepPath + " HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "kept" {
		t.Fatalf("normal request before the drop: %d %q", resp.StatusCode, body)
	}
	if _, err := conn.Write([]byte("GET " + dropPath + " HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	requireClosedWithNothingSent(t, br)

	again := dialDrop(t, addr)
	if _, err := again.Write([]byte("GET " + keepPath + " HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(bufio.NewReader(again), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("a recycled connection was left in the dropped state: %v", err)
	}
}

func TestH2DropConnectionClosesWithoutResponse(t *testing.T) {
	addr := startDropServer(t)
	rc := h2RawDial(t, addr, nil)
	const streamID = 1
	block := hpackBlock([2]string{":method", "GET"}, [2]string{":scheme", "http"}, [2]string{":authority", "x"}, [2]string{":path", dropPath})
	rc.write(H2FrameHeaders, H2FlagEndHeaders|H2FlagEndStream, streamID, block)
	for {
		f, err := rc.tryRead()
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatal("connection was left open")
			}
			return
		}
		if f.streamID == streamID {
			t.Fatalf("a dropped stream still got frame type %d", f.typ)
		}
		if f.typ == H2FrameGoAway {
			t.Fatal("a dropped connection sent GOAWAY instead of closing silently")
		}
	}
}

func TestResponseResetClearsDropConnection(t *testing.T) {
	var resp Response
	resp.DropConnection()
	resp.Reset()
	if resp.ConnectionDropped() {
		t.Fatal("Reset kept the drop flag")
	}
	resp.DropConnection()
	resp.resetFastH1()
	if resp.ConnectionDropped() {
		t.Fatal("resetFastH1 kept the drop flag")
	}
}
