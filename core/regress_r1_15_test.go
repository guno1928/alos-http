//go:build linux && amd64

package core

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func Test_GCR_r1_15_DoubleSlashAuthorityBypassesPathAclInFrontOfNetHTTPMux(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/secret", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "TOP-SECRET") })
	mux.HandleFunc("/pub", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "public") })
	ts := newTestServer(t, testServerOptions{
		Routes: func(r *Router) { r.GET("/*path", WrapHTTPHandler(mux)) },
		Setup: func(s *Server) {
			s.OnRequest(func(req *Request, resp *Response) bool {
				if strings.HasPrefix(req.Path, "/admin") && req.Header("X-Admin-Key") != "k" {
					resp.Status(403).String("forbidden")
					return false
				}
				return true
			})
		},
	})
	direct, _ := ts.rawH1(t, "GET /admin/secret HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	if direct.StatusCode != 403 {
		t.Fatalf("baseline ACL not enforced: %d", direct.StatusCode)
	}
	resp, body := ts.rawH1(t, "GET //x/admin/secret HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	t.Logf("GET //x/admin/secret -> %d %q", resp.StatusCode, body)
	if resp.StatusCode == 200 && string(body) == "TOP-SECRET" {
		t.Fatalf("path ACL on /admin bypassed with //x/admin/secret: net/http mux served %q", body)
	}
}
