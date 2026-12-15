//go:build linux && amd64

package core

import "testing"

func Test_GCR_g3a_1_DuplicateHeaderEagerCacheDisagrees(t *testing.T) {
	data := []byte("GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer first\r\nAuthorization: Bearer second\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\nOrigin: https://first.test\r\nOrigin: https://second.test\r\n\r\n")
	var req Request
	_, _, _, _, reject, _, _, ok := parseH1RequestHead(data, &req, 8192, 100)
	if !ok || reject != h1RejectNone {
		t.Fatalf("parse failed ok=%v reject=%v", ok, reject)
	}
	for _, name := range []string{"Authorization", "X-Forwarded-For", "Origin"} {
		forwarded, _ := req.findHeader(name)
		viaHeader := req.Header(name)
		if forwarded != viaHeader {
			t.Errorf("%s: Header()=%q but first line in req.Headers (what is forwarded/seen on HTTP/2)=%q", name, viaHeader, forwarded)
		}
	}
}
