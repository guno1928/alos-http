//go:build linux && amd64

package core

import (
	"sync/atomic"
	"testing"
	"time"
)

func Test_GCR_g3b_1_RootFastPathBypassesRouteLimit(t *testing.T) {
	var calls atomic.Int64
	ts := newTestServer(t, testServerOptions{
		Routes: func(r *Router) {
			r.GET("/", func(req *Request, resp *Response) {
				calls.Add(1)
				resp.Status(200).String("ok")
			}).Limit(5, time.Minute)
		},
	})
	callsAtStartup := calls.Load()
	const request = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	limited := 0
	for i := 0; i < 12; i++ {
		resp, _ := ts.rawH1(t, request)
		if resp.StatusCode == 429 {
			limited++
		}
	}
	t.Logf("handler calls at startup: %d, after 12 requests: %d, 429 responses: %d", callsAtStartup, calls.Load(), limited)
	if limited == 0 {
		t.Fatalf("route Limit(5, minute) on GET / never answered 429 for 12 requests from one IP")
	}
}
