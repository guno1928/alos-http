//go:build linux && amd64

package core

import (
	"strings"
	"testing"
)

func Test_GCR_r1_11_AnonymousSessionFloodLogsOutRealUser(t *testing.T) {
	const storeCapacity = 40
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		g := r.Group("", Sessions(SessionConfig{Store: NewMemorySessionStoreWithMaxEntries(storeCapacity)}))
		g.GET("/visit", func(req *Request, resp *Response) {
			GetSession(req).Set("visit", 1)
			resp.String("hi")
		})
		g.GET("/login", func(req *Request, resp *Response) {
			GetSession(req).Set("user", req.QueryParam("u"))
			resp.String("in")
		})
		g.GET("/me", func(req *Request, resp *Response) {
			resp.String("user=" + GetSession(req).GetString("user"))
		})
	}})
	resp, _ := ts.rawH1(t, "GET /login?u=alice HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	cookie := strings.SplitN(resp.Header.Get("Set-Cookie"), ";", 2)[0]
	if cookie == "" {
		t.Fatal("login set no cookie")
	}
	_, before := ts.rawH1(t, "GET /me HTTP/1.1\r\nHost: x\r\nCookie: "+cookie+"\r\nConnection: close\r\n\r\n")
	if string(before) != "user=alice" {
		t.Fatalf("baseline: %q", before)
	}
	for i := 0; i < 4*storeCapacity; i++ {
		ts.rawH1(t, "GET /visit HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	}
	_, after := ts.rawH1(t, "GET /me HTTP/1.1\r\nHost: x\r\nCookie: "+cookie+"\r\nConnection: close\r\n\r\n")
	if string(after) != "user=alice" {
		t.Fatalf("victim's authenticated session evicted by %d anonymous requests (store capacity %d): /me -> %q", 4*storeCapacity, storeCapacity, after)
	}
}
