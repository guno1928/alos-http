//go:build linux && amd64

package core

import (
	"testing"

	"github.com/guno1928/turbo"
)

func Test_GCR_g1a_1_OCSPStaplerFetchesLoopbackResponder(t *testing.T) {
	f := newOCSPFixture(t, true)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	store := NewCertStore()
	stapler := newOCSPStapler(store, done)
	stapler.allowAddr = publicOCSPResponder
	store.onAdd = stapler.track
	store.AddCert(f.entry(t))
	for i := 0; i < 20 && f.hits.Load() == 0; i++ {
		turbo.Sleep(ocspPollInterval)
	}
	if f.hits.Load() != 0 {
		t.Fatalf("stapler POSTed to the loopback address %s taken from the certificate AIA extension (%d hits)", f.server.URL, f.hits.Load())
	}
}
