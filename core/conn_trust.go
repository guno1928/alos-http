//go:build linux && amd64

package core

import (
	"sync/atomic"
	"time"

	"github.com/guno1928/turbo"
)

const (
	trustedAfterFastRuns  = 16
	trustSlowRunCost      = 5
	trustCreditMax        = 32
	trustPenaltyGrowth    = 4
	trustedAfterRunsMax   = 4096
	trustPauseAfterStalls = time.Second
	trustStallsPerLoopMax = inlineDemoteStalls
)

type connTrust struct {
	runsOwed atomic.Int32
	price    atomic.Int32
}

func (t *connTrust) reset() {
	t.price.Store(trustedAfterFastRuns)
	t.runsOwed.Store(trustedAfterFastRuns)
}

func (t *connTrust) revoke() {
	price := min(t.price.Load()*trustPenaltyGrowth, trustedAfterRunsMax)
	t.price.Store(price)
	t.runsOwed.Store(price)
}

func (t *connTrust) observe(elapsed time.Duration) {
	owed := t.runsOwed.Load()
	if elapsed >= inlineSlowRun {
		t.runsOwed.Store(min(owed+trustSlowRunCost, t.price.Load()))
		return
	}
	if owed > -trustCreditMax {
		t.runsOwed.Add(-1)
	}
}

func (st *inlineRoute) trusts(c *epollConn) bool {
	return c.trust.runsOwed.Load() <= 0 && turbo.UnixNano() >= st.trustAfter.Load()
}

func monotonicSince(start int64) time.Duration {
	return time.Duration(MonotonicNanotime() - start)
}
