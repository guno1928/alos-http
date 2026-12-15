//go:build linux && amd64

package core

import "testing"

func Test_GCR_g2b_1_ValidFirstWrong404(t *testing.T) {
	r := NewRouter()
	ok := func(req *Request, resp *Response) { resp.Status(200).String("ok") }
	r.GET("/abc/x", ok)
	r.POST("/other", ok)
	r.Build()

	var req Request
	req.Method = "POST"
	req.Path = "/abc/x"
	r.Lookup("POST", "/abc/x", &req)(&req, &Response{})
	if req.allow == "" {
		t.Fatalf("POST /abc/x (exists as GET) was treated as 404, want 405 with Allow; allow=%q", req.allow)
	}
}
