//go:build linux && amd64

package core

import "testing"

func Test_GCR_g2a_1_DuplicateHeaderCacheLastWins(t *testing.T) {
	data := []byte("GET /x HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer first\r\nAuthorization: Bearer second\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n\r\n")
	var req Request
	_, _, _, _, reject, _, _, ok := parseH1RequestHead(data, &req, 8192, 128)
	if !ok || reject != h1RejectNone {
		t.Fatalf("parse failed ok=%v reject=%v", ok, reject)
	}
	for _, name := range []string{"Authorization", "X-Forwarded-For"} {
		first, _ := req.findHeader(name)
		if got := req.Header(name); got != first {
			t.Errorf("Header(%q)=%q but first occurrence is %q", name, got, first)
		}
	}
}
