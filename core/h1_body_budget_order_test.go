//go:build linux && amd64

package core

import (
	"sync"
	"sync/atomic"
	"testing"
)

const (
	budgetOrderUploaders   = 8
	budgetOrderRounds      = 300000
	budgetOrderBodyBytes   = 64 << 10
	budgetOrderBudgetSlots = 3
)

func TestH1BodyBudgetAdmittedUploadAlwaysFitsInFlightBudget(t *testing.T) {
	srv := &Server{}
	srv.config.MaxInFlightBodyBytes = budgetOrderBudgetSlots * budgetOrderBodyBytes
	var admitted, rejected atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < budgetOrderUploaders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &epollConn{worker: &epollWorker{server: srv}}
			for round := 0; round < budgetOrderRounds; round++ {
				if !srv.admitBody(budgetOrderBodyBytes, false) {
					continue
				}
				admitted.Add(1)
				c.h1BodyAdmitted = budgetOrderBodyBytes
				if !c.reserveH1BodyBudget(srv, budgetOrderBodyBytes) {
					rejected.Add(1)
				}
				c.releaseH1BodyBudget()
			}
		}()
	}
	wg.Wait()
	if admitted.Load() == 0 {
		t.Fatal("no upload was admitted")
	}
	if n := rejected.Load(); n != 0 {
		t.Fatalf("%d of %d admitted uploads were refused by the in-flight budget", n, admitted.Load())
	}
	if soft, hard := srv.admittedBodyBytes.Load(), srv.inFlightBodyBytes.Load(); soft != 0 || hard != 0 {
		t.Fatalf("budgets not returned: admitted=%d inFlight=%d", soft, hard)
	}
}
