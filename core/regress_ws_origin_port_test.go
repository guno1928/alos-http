//go:build linux && amd64

package core

import "testing"

func TestWebSocketSameOriginComparesPort(t *testing.T) {
	cases := []struct {
		origin, host string
		tls, same    bool
	}{
		{"https://example.com", "example.com", true, true},
		{"https://example.com", "example.com", false, true},
		{"https://EXAMPLE.com", "example.com:443", true, true},
		{"https://example.com:8443", "example.com", true, false},
		{"https://example.com:8443", "example.com:8443", true, true},
		{"http://example.com:8080", "example.com:9090", false, false},
		{"http://example.com", "example.com:8080", false, false},
		{"https://evil.test", "example.com", true, false},
		{"http://[::1]:8080", "[::1]:8080", false, true},
		{"http://[::1]:8080", "[::1]:9090", false, false},
	}
	for _, c := range cases {
		if got := wsSameOrigin(c.origin, c.host, c.tls); got != c.same {
			t.Errorf("wsSameOrigin(%q, %q, tls=%v) = %v, want %v", c.origin, c.host, c.tls, got, c.same)
		}
	}
}
