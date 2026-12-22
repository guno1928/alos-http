//go:build linux && amd64

package core

import (
	"sync"
	"testing"
	"time"
)

func TestHandlerPoolRetiresIdleWorkers(t *testing.T) {
	const burst = 64
	p := newHandlerPool(burst)
	defer p.close()
	runBurst := func() {
		var running, finished sync.WaitGroup
		running.Add(burst)
		for range burst {
			finished.Add(1)
			p.run(func() {
				defer finished.Done()
				running.Done()
				running.Wait()
			})
		}
		finished.Wait()
	}
	runBurst()
	if got := p.workers.Load(); got == 0 {
		t.Fatal("no worker stayed for reuse")
	}
	deadline := time.Now().Add(3 * time.Second)
	for p.workers.Load() > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d idle workers never retired", p.workers.Load())
		}
		p.trimIdle()
		time.Sleep(time.Millisecond)
	}
	runBurst()
}

func TestBufStackDropsOnlyWhatWentUnused(t *testing.T) {
	var s epollBufStack
	const held, busy = 10, 3
	for range held {
		s.push(make([]byte, 1))
	}
	s.dropUnused()
	for range 5 {
		var taken [busy][]byte
		for i := range taken {
			taken[i] = s.pop()
		}
		for _, b := range taken {
			s.push(b)
		}
	}
	s.dropUnused()
	if len(s.bufs) != busy {
		t.Fatalf("kept %d buffers, want the %d that were in use", len(s.bufs), busy)
	}
	s.dropUnused()
	if len(s.bufs) != 0 || s.pop() != nil {
		t.Fatalf("%d unused buffers kept", len(s.bufs))
	}
}
