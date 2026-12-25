//go:build linux && amd64

package core

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestEventBatchFollowsRequestsPerConnection(t *testing.T) {
	for _, c := range []struct{ events, queued, want int }{
		{0, 0, 32}, {32, 0, 32}, {32, 32, 32}, {10, 50, 16}, {32, 640, 4}, {4, 80, 4}, {4, 4000, 4}, {0, 100, 4}, {32, 40, 32},
	} {
		if got := nextEventBatch(c.events, c.queued); got != c.want {
			t.Errorf("%d events with %d requests: next batch %d, want %d", c.events, c.queued, got, c.want)
		}
	}
}

func TestSmallRoundsOnlyWhenNobodyIsKeptWaiting(t *testing.T) {
	const small = 4
	for name, c := range map[string]struct {
		queued, waiting int
		cost            time.Duration
		want            int
	}{
		"nothing left and fast handlers":    {0, 0, 2 * time.Microsecond, small},
		"requests left over":                {1, 0, 2 * time.Microsecond, epollEventBatch},
		"requests waiting for their turn":   {0, 1, 2 * time.Microsecond, epollEventBatch},
		"slow handlers":                     {0, 0, 50 * time.Microsecond, epollEventBatch},
		"a worker that has just taken over": {0, 0, inlineWatchTick, epollEventBatch},
	} {
		w := &epollWorker{events: make([]unix.EpollEvent, epollEventBatch), eventBatch: small, inlineQ: make([]inlineTask, c.queued), inlineWaiting: c.waiting, handlerCost: int64(c.cost)}
		if got := w.eventsToRead(); got != c.want {
			t.Errorf("%s: reads %d connections, want %d", name, got, c.want)
		}
	}
}
