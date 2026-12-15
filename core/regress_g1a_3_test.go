//go:build linux && amd64

package core

import (
	"runtime"
	"strings"
	"testing"

	"github.com/guno1928/turbo"
)

func countOCSPRunGoroutines() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "(*ocspStapler).run(")
}

func Test_GCR_g1a_3_OCSPStaplerGoroutinePerReplacedEntry(t *testing.T) {
	const replacements = 8
	f := newOCSPFixture(t, true)
	store, _ := newTrackedStore(t)
	for i := 1; i <= replacements; i++ {
		store.AddCert(f.entry(t))
		for j := 0; j < 40 && f.hits.Load() < int64(i); j++ {
			turbo.Sleep(ocspPollInterval)
		}
		if got := f.hits.Load(); got < int64(i) {
			t.Fatalf("only %d fetches after %d adds", got, i)
		}
	}
	live := countOCSPRunGoroutines()
	if live > 1 {
		t.Fatalf("%d stapler goroutines are alive for 1 current certificate; replaced entries stay pinned (with their chain and private key) until their refresh sleep ends", live)
	}
}
