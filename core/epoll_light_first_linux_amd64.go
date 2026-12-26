//go:build linux && amd64

package core

import "github.com/guno1928/turbo"

const (
	loadWindowShift  = 28
	lightConnMaxLoad = 64
	heavyTurnSkips   = 2
)

type connLoad struct {
	window   int64
	current  int32
	previous int32
}

func currentLoadWindow() int64 {
	return turbo.Now() >> loadWindowShift
}

func (l *connLoad) roll(window int64) {
	if window == l.window {
		return
	}
	l.previous = 0
	if window == l.window+1 {
		l.previous = l.current
	}
	l.window, l.current = window, 0
}

func (l *connLoad) add(window int64) {
	l.roll(window)
	l.current++
}

func (l *connLoad) heavy(window int64) bool {
	l.roll(window)
	return max(l.current, l.previous) > lightConnMaxLoad
}

func (w *epollWorker) takeEvents(c *epollConn, evs uint32) {
	if c.queuedEvents != 0 {
		c.queuedEvents |= evs
		return
	}
	if c.load.heavy(w.loadWindow) {
		c.queuedEvents = evs
		w.heavyReady = append(w.heavyReady, c.ref())
		return
	}
	w.lightServed = true
	w.serviceConn(c, evs)
}

func (w *epollWorker) heavyWaiting() bool {
	return w.heavyNext < len(w.heavyReady)
}

func (w *epollWorker) serveHeavy(backlogged bool) {
	if !w.heavyWaiting() {
		return
	}
	if (w.lightServed || backlogged) && w.heavySkipped < heavyTurnSkips {
		w.heavySkipped++
		return
	}
	w.heavySkipped = 0
	queued, served := w.inlineQueued(), 0
	for w.heavyWaiting() && served < w.eventBatch {
		ref := w.heavyReady[w.heavyNext]
		w.heavyReady[w.heavyNext] = epollConnRef{}
		w.heavyNext++
		if !ref.live() || ref.c.queuedEvents == 0 {
			continue
		}
		evs := ref.c.queuedEvents
		ref.c.queuedEvents = 0
		w.serviceConn(ref.c, evs)
		served++
	}
	w.eventBatch = nextEventBatch(served, w.inlineQueued()-queued)
	w.compactHeavyReady()
}

func (w *epollWorker) compactHeavyReady() {
	if w.heavyNext <= len(w.heavyReady)/2 {
		return
	}
	kept := copy(w.heavyReady, w.heavyReady[w.heavyNext:])
	clear(w.heavyReady[kept:])
	w.heavyReady, w.heavyNext = w.heavyReady[:kept], 0
}
