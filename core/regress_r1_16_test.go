//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/guno1928/turbo"
)

func Test_GCR_r1_16_OneStalledDownloadBlocksUpstreamLoopForEveryProxiedRequest(t *testing.T) {
	runtime.GOMAXPROCS(1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/big" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		chunk := make([]byte, 64<<10)
		for i := 0; i < 1024; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	t.Cleanup(origin.Close)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	srv := New(Config{Addr: addr, PlainHTTP: true, HTTPAddr: "-", Listeners: 1, MaxConnsPerIP: -1})
	srv.AddProxyDomain(DomainConfig{Domain: "origin.test", Backends: []BackendConfig{{Addr: strings.TrimPrefix(origin.URL, "http://")}}})
	srv.OnRequest(func(req *Request, resp *Response) bool { return true })
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() { stopServer(srv) })
	waitForProxy(t, addr)

	stalled, err := net.DialTimeout("tcp4", addr, harnessIOTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stalled.Close() })
	_, _ = io.WriteString(stalled, "GET /big HTTP/1.1\r\nHost: origin.test\r\n\r\n")
	for i := 0; i < 3; i++ {
		turbo.Sleep(150 * 1e6)
	}

	innocent, err := net.DialTimeout("tcp4", addr, harnessIOTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = innocent.Close() })
	_ = innocent.SetDeadline(wallDeadline(harnessIOTimeout))
	_, _ = io.WriteString(innocent, "GET /small HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(innocent), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("an unrelated small proxied request got no response while one client sits on a stalled download: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
