//go:build linux && amd64

package core

import "testing"

func TestClientAuthWithoutCAPoolRejectsEveryCertificate(t *testing.T) {
	leaf := r2SelfSignedCert(t)
	for _, mode := range []ClientAuthType{VerifyClientCertIfGiven, RequireAndVerifyClientCert} {
		policy := clientAuthPolicy{mode: mode}
		if _, alert, ok := policy.checkChain(leaf.Certificate); ok || alert != alertUnknownCA {
			t.Fatalf("mode %v with no CA pool: ok=%v alert=%v, want a refused chain with unknown_ca", mode, ok, alert)
		}
	}
}
