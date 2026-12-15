//go:build linux && amd64

package core

import (
	"io"
	"os"
	"testing"
)

func Test_GCR_g2b_5_SecurityHeadersMissingOnSendFileAndStatic(t *testing.T) {
	name := "zz_gcr_g2b_5.txt"
	if err := os.WriteFile(name, []byte("hello file body"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(name) })
	ts := newTestServer(t, testServerOptions{TLS: true, Routes: func(r *Router) {
		r.Use(SecurityHeaders(DefaultSecurityHeaders()))
		r.GET("/plain", func(req *Request, resp *Response) { resp.Status(200).String("x") })
		r.GET("/f", func(req *Request, resp *Response) { _ = resp.SendFile(name) })
	}})
	for _, alpn := range []string{"http/1.1", "h2"} {
		c := ts.client(t, alpn)
		get := func(path string) string {
			resp, err := c.Get(ts.url(path))
			if err != nil {
				t.Fatalf("%s %s: %v", alpn, path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return resp.Header.Get("X-Content-Type-Options")
		}
		plain, file := get("/plain"), get("/f")
		t.Logf("%s nosniff plain=%q sendfile=%q", alpn, plain, file)
		if plain != "" && file == "" {
			t.Errorf("%s: SecurityHeaders applied to normal response but not to SendFile response", alpn)
		}
	}
}
