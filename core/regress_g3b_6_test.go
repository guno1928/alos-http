//go:build linux && amd64

package core

import "testing"

func Test_GCR_g3b_6_RootFastPathSharesSessionCookie(t *testing.T) {
	ts := newTestServer(t, testServerOptions{
		Routes: func(r *Router) {
			sessions := r.Group("", Sessions(SessionConfig{}))
			sessions.GET("/", func(req *Request, resp *Response) {
				GetSession(req).Set("visits", 1)
				resp.Status(200).String("ok")
			})
		},
	})
	const request = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	a, _ := ts.rawH1(t, request)
	b, _ := ts.rawH1(t, request)
	cookieA, cookieB := a.Header.Get("Set-Cookie"), b.Header.Get("Set-Cookie")
	t.Logf("client A: %q", cookieA)
	t.Logf("client B: %q", cookieB)
	if cookieA == "" || cookieA == cookieB {
		t.Fatalf("two independent clients received the same session cookie (A=%q B=%q)", cookieA, cookieB)
	}
}
