//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func Test_GCR_r1_5_DuplicateAuthorizationGatewayChecksLastBackendTrustsFirst(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "backend-sees="+r.Header.Get("Authorization"))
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
	const lowPrivToken = "Bearer low-priv-valid"
	srv.OnRequest(func(req *Request, resp *Response) bool {
		if req.Header("Authorization") != lowPrivToken {
			resp.Status(401).String("gateway: unauthorized")
			return false
		}
		return true
	})
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() { stopServer(srv) })
	waitForProxy(t, addr)

	c, err := net.DialTimeout("tcp4", addr, harnessIOTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(wallDeadline(harnessIOTimeout))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: origin.test\r\nAuthorization: Bearer admin-forged\r\nAuthorization: "+lowPrivToken+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == 200 && strings.Contains(string(body), "admin-forged") {
		t.Fatalf("gateway accepted the request on the LAST Authorization line but the backend acted on the FIRST: status %d body %q", resp.StatusCode, body)
	}
}
