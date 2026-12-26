//go:build linux && amd64

package core

import "testing"

func TestEventBatchFollowsRequestsPerConnection(t *testing.T) {
	for _, c := range []struct{ events, queued, want int }{
		{0, 0, 32}, {32, 0, 32}, {32, 32, 32}, {10, 50, 16}, {32, 640, 4}, {4, 80, 4}, {4, 4000, 4}, {0, 100, 4}, {32, 40, 32},
	} {
		if got := nextEventBatch(c.events, c.queued); got != c.want {
			t.Errorf("%d events with %d requests: next batch %d, want %d", c.events, c.queued, got, c.want)
		}
	}
}
