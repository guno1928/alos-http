//go:build linux && amd64

package core

import (
	"context"
	"testing"
	"time"
)

func Test_GCR_g3a_2_TimeoutPanicBecomes200(t *testing.T) {
	var req Request
	req.ctx = context.Background()
	req.Method = "POST"
	req.Path = "/admin"
	resp := ResponsePool.Get().(*Response)
	resp.Reset()
	handler := func(req *Request, resp *Response) {
		panic("handler blew up before it could write an error")
	}
	Timeout(time.Second)(handler)(&req, resp)
	if resp.StatusCode == 200 {
		t.Fatalf("handler panicked but the client would receive status %d with body %q", resp.StatusCode, resp.GetBody())
	}
}
