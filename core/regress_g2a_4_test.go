//go:build linux && amd64

package core

import "testing"

func Test_GCR_g2a_4_CookieValueIsMangled(t *testing.T) {
	cookies := appendCookieHeader(nil, "tok=a+b%3Bc%0D%0A", 10)
	if len(cookies) != 1 || cookies[0].Value != "a+b%3Bc%0D%0A" {
		t.Fatalf("cookie value was rewritten to %q", cookies[0].Value)
	}
}
