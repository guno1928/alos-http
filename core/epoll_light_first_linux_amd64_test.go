//go:build linux && amd64

package core

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	lightFirstHeavyConns   = 40
	lightFirstPipelined    = 25
	lightFirstRounds       = 40
	lightFirstVisits       = 60
	lightFirstReplyCeiling = 20 * time.Second
	lightFirstWaitMax      = 100 * time.Millisecond
)

func lightFirstConn(t *testing.T, w *epollWorker, requests int32) *epollConn {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := w.pool.get()
	c.worker = w
	c.fd = pair[0]
	c.queuedEvents = 0
	c.load = connLoad{window: w.loadWindow, current: requests}
	t.Cleanup(func() {
		_ = unix.Close(pair[1])
		if c.fd >= 0 {
			_ = unix.Close(c.fd)
		}
	})
	return c
}

func lightFirstWorker(t *testing.T) *epollWorker {
	t.Helper()
	w, _ := newB2Worker(t)
	w.loadWindow = currentLoadWindow()
	w.eventBatch = epollEventBatchMax
	return w
}

func wasServed(c *epollConn) bool { return c.fd < 0 }

func startPass(w *epollWorker) { w.lightServed = false }

func TestLightConnectionIsServedBeforeAllHeavyOnes(t *testing.T) {
	w := lightFirstWorker(t)
	var heavy []*epollConn
	for range lightFirstHeavyConns {
		c := lightFirstConn(t, w, lightConnMaxLoad+1)
		heavy = append(heavy, c)
		w.takeEvents(c, unix.EPOLLERR)
	}
	light := lightFirstConn(t, w, lightConnMaxLoad-1)
	w.takeEvents(light, unix.EPOLLERR)
	if !wasServed(light) {
		t.Fatal("the light connection was put behind the heavy ones")
	}
	for i, c := range heavy {
		if wasServed(c) {
			t.Fatalf("heavy connection %d was served before the light one", i)
		}
	}
}

func TestHeavyConnectionsWaitOnlyAFewTurnsForLightOnes(t *testing.T) {
	w := lightFirstWorker(t)
	heavy := lightFirstConn(t, w, lightConnMaxLoad+1)
	w.takeEvents(heavy, unix.EPOLLERR)
	for turn := range heavyTurnSkips {
		startPass(w)
		w.takeEvents(lightFirstConn(t, w, 0), unix.EPOLLERR)
		w.serveHeavy(false)
		if wasServed(heavy) {
			t.Fatalf("the heavy connection was served on turn %d, before it had waited %d", turn, heavyTurnSkips)
		}
	}
	startPass(w)
	w.takeEvents(lightFirstConn(t, w, 0), unix.EPOLLERR)
	w.serveHeavy(true)
	if !wasServed(heavy) {
		t.Fatalf("the heavy connection was still waiting after %d turns", heavyTurnSkips)
	}
}

func TestHeavyConnectionsAreServedAtOnceWhenAlone(t *testing.T) {
	w := lightFirstWorker(t)
	var heavy []*epollConn
	for range lightFirstHeavyConns {
		c := lightFirstConn(t, w, lightConnMaxLoad+1)
		heavy = append(heavy, c)
		w.takeEvents(c, unix.EPOLLERR)
	}
	startPass(w)
	w.serveHeavy(false)
	for i, c := range heavy {
		if want := i < epollEventBatchMax; wasServed(c) != want {
			t.Fatalf("connection %d: served %v, want %v", i, !want, want)
		}
	}
	w.eventBatch = epollEventBatchMax
	w.serveHeavy(false)
	if w.heavyWaiting() || len(w.heavyReady) != 0 {
		t.Fatalf("%d connections left in the queue after everyone was served", len(w.heavyReady)-w.heavyNext)
	}
}

func TestEventsOfAWaitingConnectionAreKept(t *testing.T) {
	w := lightFirstWorker(t)
	c := lightFirstConn(t, w, lightConnMaxLoad+1)
	w.takeEvents(c, unix.EPOLLIN)
	c.load = connLoad{}
	w.takeEvents(c, unix.EPOLLOUT)
	w.takeEvents(c, unix.EPOLLRDHUP)
	if want := uint32(unix.EPOLLIN | unix.EPOLLOUT | unix.EPOLLRDHUP); c.queuedEvents != want {
		t.Fatalf("queued events %#x, want %#x", c.queuedEvents, want)
	}
	if len(w.heavyReady) != 1 {
		t.Fatalf("the connection is queued %d times, want once", len(w.heavyReady))
	}
}

func TestClosedAndReusedConnectionIsNotServedFromTheQueue(t *testing.T) {
	w := lightFirstWorker(t)
	closed := lightFirstConn(t, w, lightConnMaxLoad+1)
	reused := lightFirstConn(t, w, lightConnMaxLoad+1)
	w.takeEvents(closed, unix.EPOLLERR)
	w.takeEvents(reused, unix.EPOLLERR)
	w.closeConn(closed)
	fd := reused.fd
	reused.generation++
	reused.queuedEvents = 0
	startPass(w)
	w.serveHeavy(false)
	if reused.fd != fd {
		t.Fatal("a new connection was closed by an event that belonged to the previous one")
	}
	if w.heavyWaiting() {
		t.Fatal("dead entries were left in the queue")
	}
}

func TestLoopDoesNotSleepWhileHeavyConnectionsWait(t *testing.T) {
	w := lightFirstWorker(t)
	w.takeEvents(lightFirstConn(t, w, lightConnMaxLoad+1), unix.EPOLLERR)
	start := MonotonicNanotime()
	if _, err := w.waitEvents(); err != nil && err != unix.EINTR {
		t.Fatal(err)
	}
	if waited := monotonicSince(start); waited > lightFirstWaitMax {
		t.Fatalf("the loop slept %v with a connection waiting for its turn", waited)
	}
}

func TestConnectionIsHeavyOnlyWhileItKeepsSending(t *testing.T) {
	const window = 100
	var l connLoad
	for range lightConnMaxLoad {
		l.add(window)
	}
	if l.heavy(window) {
		t.Fatalf("%d requests already count as heavy", lightConnMaxLoad)
	}
	l.add(window)
	if !l.heavy(window) || !l.heavy(window+1) {
		t.Fatal("a busy connection must stay heavy for the rest of this window and the next")
	}
	if l.heavy(window + 2) {
		t.Fatal("a connection that went quiet must become light again")
	}
	for range lightConnMaxLoad + 1 {
		l.add(window + 2)
	}
	if l.heavy(window + 9) {
		t.Fatal("load from long ago still counts")
	}
}

func TestEveryRequestIsAnsweredWhileConnectionsTurnHeavyAndLight(t *testing.T) {
	ts := newTestServer(t, testServerOptions{Routes: newInlineSafetyApp().routes})
	const request = "GET /fast HTTP/1.1\r\nHost: x.test\r\n\r\n"
	burst := strings.Repeat(request, lightFirstPipelined)
	exchange := func(rounds, perRound int, payload string) {
		c, err := net.Dial("tcp4", ts.addr)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(lightFirstReplyCeiling))
		replies := bufio.NewReader(c)
		for round := range rounds {
			if _, err := io.WriteString(c, payload); err != nil {
				t.Errorf("round %d: %v", round, err)
				return
			}
			for i := range perRound {
				resp, err := http.ReadResponse(replies, nil)
				if err != nil {
					t.Errorf("round %d reply %d: %v", round, i, err)
					return
				}
				body, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != 200 || string(body) != "fast" {
					t.Errorf("round %d reply %d: %d %q %v", round, i, resp.StatusCode, body, err)
					return
				}
			}
		}
	}
	var wg sync.WaitGroup
	for range lightFirstHeavyConns {
		wg.Go(func() { exchange(lightFirstRounds, lightFirstPipelined, burst) })
		wg.Go(func() { exchange(lightFirstVisits, 1, request) })
	}
	wg.Wait()
}
