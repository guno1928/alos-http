//go:build linux && amd64

package core

import (
	"testing"
)

func Test_GCR_r1_6_RootMemoisedAcrossHostsAndBreaksWebSocketAtRoot(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: func(r *Router) {
		r.GET("/", func(req *Request, resp *Response) {
			if req.Header("Upgrade") != "" {
				ServeWebSocket(req, resp, func(ws *WSConn) { _ = ws.Close() })
				return
			}
			resp.String("tenant=" + req.Host + " ua=" + req.Header("User-Agent"))
		})
	}})
	_, a := ts.rawH1(t, "GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: alice-browser\r\nConnection: close\r\n\r\n")
	_, b := ts.rawH1(t, "GET / HTTP/1.1\r\nHost: b.test\r\nUser-Agent: bob-browser\r\nConnection: close\r\n\r\n")
	t.Logf("a.test -> %q ; b.test -> %q", a, b)
	if string(a) != "tenant=a.test ua=alice-browser" || string(b) != "tenant=b.test ua=bob-browser" {
		t.Errorf("root handler output depends on the request but was served frozen: a=%q b=%q", a, b)
	}
	resp, body := ts.rawH1(t, "GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	t.Logf("websocket upgrade on / -> %d %q", resp.StatusCode, body)
	if resp.StatusCode != 101 {
		t.Errorf("WebSocket upgrade on GET / answered %d instead of 101", resp.StatusCode)
	}
}
