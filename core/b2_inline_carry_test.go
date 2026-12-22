//go:build linux && amd64

package core

import (
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/guno1928/turbo"
)

const (
	b2SmallQueue     = 10
	b2LargeQueue     = inlineSpillTailMax + b2SmallQueue
	b2TestCarryCap   = 2 * inlineSpillTailMax
	b2Overflow       = 5
	b2SlowTaskIndex  = 3
	b2SpillWait      = 2 * time.Second
	b2SpillPoll      = 15 * time.Millisecond
	b2DeadlinePassed = int64(time.Millisecond)
)

type b2Recorder struct {
	mu  sync.Mutex
	ids []uint32
}

func (r *b2Recorder) record(id uint32) {
	r.mu.Lock()
	r.ids = append(r.ids, id)
	r.mu.Unlock()
}

func (r *b2Recorder) snapshot() []uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ids)
}

func (r *b2Recorder) reset() {
	r.mu.Lock()
	r.ids = r.ids[:0]
	r.mu.Unlock()
}

func newB2Worker(t *testing.T) (*epollWorker, *epollConn) {
	t.Helper()
	w := newWorkerForBackendTest(t)
	w.handlers = newHandlerPool(handlerPoolWorkersPerLoop)
	t.Cleanup(w.handlers.close)
	w.server.fastDispatch.Store(true)
	c := w.pool.get()
	c.worker = w
	return w, c
}

func b2QueueStreams(w *epollWorker, c *epollConn, rec *b2Recorder, first, count uint32, slow func(id uint32)) []uint32 {
	ids := make([]uint32, 0, count)
	for id := first; id < first+count; id++ {
		s := StreamPool.Get().(*H2Stream)
		s.Reset()
		s.ID = id
		s.conn = c
		s.req.Reset()
		s.resp.Reset()
		s.req.StreamID = id
		s.handler = func(req *Request, resp *Response) {
			if slow != nil {
				slow(req.StreamID)
			}
			rec.record(req.StreamID)
		}
		w.inlineQ = append(w.inlineQ, inlineTask{stream: s})
		ids = append(ids, id)
	}
	return ids
}

func b2FreshPass(w *epollWorker) {
	w.startInlineBudget()
}

func b2LongPass(w *epollWorker) {
	w.inlineSpillAt = turbo.Now() + int64(b2SpillWait)
	w.inlineDeadline = w.inlineSpillAt
	w.inlineCarried = false
}

func b2PassDeadline(w *epollWorker) {
	w.inlineSpillAt = turbo.Now() - b2DeadlinePassed
	w.inlineDeadline = turbo.Now() - b2DeadlinePassed
	w.inlineCarried = false
}

func b2PassSpillWindow(w *epollWorker) {
	w.inlineSpillAt = turbo.Now() - b2DeadlinePassed
	w.inlineDeadline = turbo.Now() + int64(b2SpillWait)
	w.handlerCost = int64(b2SpillWait)
	w.inlineCarried = false
}

func b2WaitRecorded(t *testing.T, rec *b2Recorder, n int) []uint32 {
	t.Helper()
	deadline := turbo.Now() + int64(b2SpillWait)
	for turbo.Now() < deadline {
		if got := rec.snapshot(); len(got) >= n {
			return got
		}
		time.Sleep(b2SpillPoll)
	}
	t.Fatalf("only %d of %d spilled handlers ran", len(rec.snapshot()), n)
	return nil
}

func b2RunQueue(t *testing.T, w *epollWorker) {
	t.Helper()
	if !w.runInlineQueue() {
		t.Fatal("runInlineQueue reported a hand-off")
	}
}

func b2QueueClean(w *epollWorker) bool {
	return !slices.ContainsFunc(w.inlineQ[len(w.inlineQ):cap(w.inlineQ)], func(task inlineTask) bool { return task.stream != nil || task.conn != nil })
}

func TestB2InlineQueueCarriesPastDeadlineWithoutSpawning(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2LargeQueue, nil)
	b2PassDeadline(w)
	b2RunQueue(t, w)
	if w.spawned != 0 {
		t.Fatalf("%d handlers spilled to goroutines, want 0 below the carry cap", w.spawned)
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("handlers %v ran after the budget had expired", got)
	}
	if !w.inlineCarried || w.inlineRunnable() || !w.inlinePending() || w.inlineHead != 0 || len(w.inlineQ) != b2LargeQueue {
		t.Fatalf("carried=%v runnable=%v pending=%v head=%d len=%d", w.inlineCarried, w.inlineRunnable(), w.inlinePending(), w.inlineHead, len(w.inlineQ))
	}
	b2LongPass(w)
	if !w.inlineRunnable() {
		t.Fatal("a fresh budget did not make the carried queue runnable")
	}
	b2RunQueue(t, w)
	if got := rec.snapshot(); !slices.Equal(got, ids) {
		t.Fatalf("carried handlers ran out of order or incompletely (%d of %d)", len(got), len(ids))
	}
	if w.spawned != 0 || w.inlinePending() || len(w.inlineQ) != 0 {
		t.Fatalf("spawned=%d pending=%v len=%d after the carried queue drained", w.spawned, w.inlinePending(), len(w.inlineQ))
	}
}

func TestB2InlineCarryCapDefault(t *testing.T) {
	w, _ := newB2Worker(t)
	if w.carryLimit() != inlineCarryMax {
		t.Fatalf("carry limit %d, want the %d floor", w.carryLimit(), inlineCarryMax)
	}
	perConn := int(w.server.h2MaxStreams())
	conns := inlineCarryMax/perConn + b2Overflow
	for w.pool.slotsHeld() < conns {
		w.pool.get()
	}
	if want := w.pool.slotsHeld() * perConn; w.carryLimit() != want {
		t.Fatalf("carry limit %d with %d live connections, want %d", w.carryLimit(), w.pool.slotsHeld(), want)
	}
	w.inlineCarryCap = b2TestCarryCap
	if w.carryLimit() != b2TestCarryCap {
		t.Fatalf("carry limit %d, want %d", w.carryLimit(), b2TestCarryCap)
	}
}

func TestB2InlineQueueSpillsOnlyBeyondCarryCap(t *testing.T) {
	w, c := newB2Worker(t)
	w.inlineCarryCap = b2TestCarryCap
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2TestCarryCap+b2Overflow, nil)
	b2PassDeadline(w)
	b2RunQueue(t, w)
	if w.spawned != b2Overflow {
		t.Fatalf("%d handlers spilled, want %d", w.spawned, b2Overflow)
	}
	if len(w.inlineQ) != b2TestCarryCap || w.inlineHead != 0 {
		t.Fatalf("carried %d tasks from head %d, want %d from 0", len(w.inlineQ), w.inlineHead, b2TestCarryCap)
	}
	for i, task := range w.inlineQ {
		if task.stream == nil || task.stream.ID != ids[i] {
			t.Fatalf("carried slot %d holds the wrong task", i)
		}
	}
	if !b2QueueClean(w) {
		t.Fatal("the queue's spare capacity still references spilled or carried tasks")
	}
	spilled := b2WaitRecorded(t, rec, b2Overflow)
	slices.Sort(spilled)
	if !slices.Equal(spilled, ids[b2TestCarryCap:]) {
		t.Fatalf("spilled handlers %v, want the %d newest tasks", spilled, b2Overflow)
	}
	rec.reset()
	w.spawned = 0
	b2LongPass(w)
	b2RunQueue(t, w)
	if got := rec.snapshot(); !slices.Equal(got, ids[:b2TestCarryCap]) {
		t.Fatalf("carried handlers ran out of order or incompletely (%d of %d)", len(got), b2TestCarryCap)
	}
	if w.spawned != 0 || w.inlinePending() {
		t.Fatalf("spawned=%d pending=%v after the carried queue drained", w.spawned, w.inlinePending())
	}
}

func TestB2InlineCarryCompactsConsumedPrefix(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2SmallQueue, nil)
	consumed := b2SmallQueue - b2SlowTaskIndex - 1
	for i := 0; i < consumed; i++ {
		w.inlineQ[i] = inlineTask{}
	}
	w.inlineHead = consumed
	w.carryInline()
	if w.inlineHead != 0 || len(w.inlineQ) != b2SmallQueue-consumed {
		t.Fatalf("head=%d len=%d after compaction, want 0 and %d", w.inlineHead, len(w.inlineQ), b2SmallQueue-consumed)
	}
	for i, task := range w.inlineQ {
		if task.stream == nil || task.stream.ID != ids[consumed+i] {
			t.Fatalf("compacted slot %d holds the wrong task", i)
		}
	}
	if !b2QueueClean(w) {
		t.Fatal("compaction left stale task references behind the queue")
	}
}

func TestB2InlineQueueCarriesRestWhenBudgetEndsMidQueue(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	slow := func(id uint32) {
		if id != b2SlowTaskIndex {
			return
		}
		for turbo.Now() <= w.inlineDeadline {
			runtime.Gosched()
		}
	}
	ids := b2QueueStreams(w, c, rec, 1, b2LargeQueue, slow)
	b2FreshPass(w)
	b2RunQueue(t, w)
	if got := rec.snapshot(); !slices.Equal(got, ids[:b2SlowTaskIndex]) {
		t.Fatalf("handlers %v ran before the budget ended, want %v", got, ids[:b2SlowTaskIndex])
	}
	if w.spawned != 0 || !w.inlineCarried || len(w.inlineQ)-w.inlineHead != b2LargeQueue-b2SlowTaskIndex {
		t.Fatalf("spawned=%d carried=%v queued=%d", w.spawned, w.inlineCarried, len(w.inlineQ)-w.inlineHead)
	}
	b2LongPass(w)
	b2RunQueue(t, w)
	if got := rec.snapshot(); !slices.Equal(got, ids) {
		t.Fatalf("handlers ran out of order or incompletely (%d of %d)", len(got), len(ids))
	}
}

func TestB2InlineRunsSmallQueueInsideSpillWindow(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2SmallQueue, nil)
	b2FreshPass(w)
	b2RunQueue(t, w)
	if w.spawned != 0 || w.inlinePending() {
		t.Fatalf("spawned=%d pending=%v, want every task run inline", w.spawned, w.inlinePending())
	}
	if got := rec.snapshot(); !slices.Equal(got, ids) {
		t.Fatalf("handlers ran %v, want %v inline in order", got, ids)
	}
}

func TestB2InlineSpillsSmallTailAfterFirstInlineRun(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2SmallQueue, nil)
	b2PassSpillWindow(w)
	b2RunQueue(t, w)
	if w.spawned != b2SmallQueue-1 || w.inlineCarried || w.inlinePending() || len(w.inlineQ) != 0 || w.inlineHead != 0 {
		t.Fatalf("spawned=%d carried=%v pending=%v len=%d head=%d, want the first task inline and the rest spilled", w.spawned, w.inlineCarried, w.inlinePending(), len(w.inlineQ), w.inlineHead)
	}
	if !b2QueueClean(w) {
		t.Fatal("the queue still references spilled tasks")
	}
	all := b2WaitRecorded(t, rec, b2SmallQueue)
	if all[0] != ids[0] {
		t.Fatalf("first handler %d, want %d to run inline before the spill", all[0], ids[0])
	}
	slices.Sort(all)
	if !slices.Equal(all, ids) {
		t.Fatalf("handlers %v, want %v", all, ids)
	}
}

func TestB2InlineRunsLoneTaskInlineAfterSpillWindow(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, 1, nil)
	b2PassSpillWindow(w)
	b2RunQueue(t, w)
	if w.spawned != 0 || w.inlinePending() {
		t.Fatalf("spawned=%d pending=%v, want a lone task run inline", w.spawned, w.inlinePending())
	}
	if got := rec.snapshot(); !slices.Equal(got, ids) {
		t.Fatalf("handlers ran %v, want %v", got, ids)
	}
}

func TestB2InlineRunsLargeQueueDownToTailThenSpills(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2LargeQueue, nil)
	b2PassSpillWindow(w)
	b2RunQueue(t, w)
	if w.spawned != inlineSpillTailMax || w.inlineCarried || w.inlinePending() {
		t.Fatalf("spawned=%d carried=%v pending=%v, want the last %d tasks spilled", w.spawned, w.inlineCarried, w.inlinePending(), inlineSpillTailMax)
	}
	all := b2WaitRecorded(t, rec, b2LargeQueue)
	inline := b2LargeQueue - inlineSpillTailMax
	if !slices.Equal(all[:inline], ids[:inline]) {
		t.Fatalf("inline prefix ran %v, want %v", all[:inline], ids[:inline])
	}
	slices.Sort(all)
	if !slices.Equal(all, ids) {
		t.Fatal("some handlers ran twice or never")
	}
}

func TestB2InlineFinishesCheapTailInsteadOfSpilling(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2LargeQueue, nil)
	b2PassSpillWindow(w)
	w.handlerCost = 0
	b2RunQueue(t, w)
	if w.spawned != 0 || w.inlinePending() {
		t.Fatalf("spawned=%d pending=%v, want cheap handlers finished inline", w.spawned, w.inlinePending())
	}
	if got := rec.snapshot(); !slices.Equal(got, ids) {
		t.Fatalf("handlers ran out of order or incompletely (%d of %d)", len(got), len(ids))
	}
}

func TestB2SpillKeepsStreamsOfConnectionsWithUnsentReplies(t *testing.T) {
	w, c := newB2Worker(t)
	rec := &b2Recorder{}
	ids := b2QueueStreams(w, c, rec, 1, b2SmallQueue, nil)
	w.maxPendingWrite = epollMaxPendingWriteDefault
	c.h2.parkedBytes = 1
	b2PassSpillWindow(w)
	b2RunQueue(t, w)
	if w.spawned != 0 || !w.inlineCarried || len(w.inlineQ)-w.inlineHead != b2SmallQueue-1 {
		t.Fatalf("spawned=%d carried=%v queued=%d, want the tail kept on the loop", w.spawned, w.inlineCarried, len(w.inlineQ)-w.inlineHead)
	}
	b2LongPass(w)
	b2RunQueue(t, w)
	if got := rec.snapshot(); !slices.Equal(got, ids) {
		t.Fatalf("handlers ran out of order or incompletely (%d of %d)", len(got), len(ids))
	}
}
