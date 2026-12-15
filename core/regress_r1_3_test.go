//go:build linux && amd64

package core

import (
	"strings"
	"testing"
)

func Test_GCR_r1_3_RootSessionCookieSharedSoVictimLoginIsAttackerSession(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		g := r.Group("", Sessions(SessionConfig{}))
		g.GET("/", func(req *Request, resp *Response) {
			GetSession(req).Set("seen", true)
			resp.String("welcome")
		})
		g.GET("/login", func(req *Request, resp *Response) {
			GetSession(req).Set("user", req.QueryParam("u"))
			resp.String("logged in")
		})
		g.GET("/me", func(req *Request, resp *Response) {
			resp.String("user=" + GetSession(req).GetString("user"))
		})
	}})
	cookieOf := func(raw string) string {
		resp, _ := ts.rawH1(t, raw)
		c := resp.Header.Get("Set-Cookie")
		return strings.SplitN(c, ";", 2)[0]
	}
	const landing = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	victimCookie := cookieOf(landing)
	attackerCookie := cookieOf(landing)
	if victimCookie == "" || victimCookie != attackerCookie {
		t.Logf("cookies differ or empty: victim=%q attacker=%q", victimCookie, attackerCookie)
		return
	}
	ts.rawH1(t, "GET /login?u=alice HTTP/1.1\r\nHost: x\r\nCookie: "+victimCookie+"\r\nConnection: close\r\n\r\n")
	_, body := ts.rawH1(t, "GET /me HTTP/1.1\r\nHost: x\r\nCookie: "+attackerCookie+"\r\nConnection: close\r\n\r\n")
	if string(body) == "user=alice" {
		t.Fatalf("attacker's own landing-page cookie %q now carries the victim's login: %s", attackerCookie, body)
	}
}
