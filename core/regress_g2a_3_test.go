//go:build linux && amd64

package core

import "testing"

func Test_GCR_g2a_3_NetHTTPDoubleSlashBecomesAuthority(t *testing.T) {
	req := &Request{Method: "GET", Path: "/evil/admin", RawPath: "//evil/admin", Host: "app.test", Proto: "HTTP/1.1"}
	hr, err := newNetHTTPRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if hr.URL.Path != req.RawPath || hr.URL.Host != "" {
		t.Fatalf("core path=%q but net/http handler sees URL.Path=%q URL.Host=%q", req.Path, hr.URL.Path, hr.URL.Host)
	}
}
