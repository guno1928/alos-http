//go:build linux && amd64

package core

import "testing"

func Test_GCR_g3a_3_HTTPSRouteBackendDowngradedToPlainPort80(t *testing.T) {
	addr := normalizeRouteAddr("https://example.com")
	ds := newHTTPRouteDomain(addr, "")
	b := ds.backends[0]
	if !b.TLS && b.Addr == "example.com:80" {
		t.Fatalf("Backend %q was configured as https:// but the route dials %q in plaintext (backend.TLS=%v)", "https://example.com", b.Addr, b.TLS)
	}
}
