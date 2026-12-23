//go:build linux && amd64

package core

import (
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/guno1928/turbo"
)

const (
	goroutineRunnable    = 1
	goroutineRunning     = 2
	goroutineWaiting     = 4
	goroutineCopyStack   = 8
	goroutinePreempted   = 9
	goroutineScanBit     = 0x1000
	goroutineProbeBytes  = 256
	goroutineProbeParked = 4
	goroutineProbeTries  = 200
	goroutineProbePause  = 50 * time.Microsecond
)

var (
	goroutineStatusOffset atomic.Uintptr
	goroutineProbeOnce    sync.Once
)

func currentGoroutine() unsafe.Pointer

func goroutineStatusAt(g unsafe.Pointer, offset uintptr) uint32 {
	return atomic.LoadUint32((*uint32)(unsafe.Add(g, offset))) &^ goroutineScanBit
}

func locateGoroutineStatus() {
	release := make(chan struct{})
	defer close(release)
	started := make(chan unsafe.Pointer, goroutineProbeParked)
	var parked [goroutineProbeParked]unsafe.Pointer
	for range parked {
		go func() {
			started <- currentGoroutine()
			<-release
		}()
	}
	for i := range parked {
		parked[i] = <-started
	}
	for range goroutineProbeTries {
		turbo.Sleep(goroutineProbePause)
		if offset := soleStatusOffset(currentGoroutine(), parked[:]); offset != 0 {
			goroutineStatusOffset.Store(offset)
			return
		}
	}
}

func soleStatusOffset(running unsafe.Pointer, parked []unsafe.Pointer) uintptr {
	var found uintptr
	for offset := uintptr(0); offset < goroutineProbeBytes; offset += unsafe.Sizeof(uint32(0)) {
		if goroutineStatusAt(running, offset) != goroutineRunning || !allWaitingAt(parked, offset) {
			continue
		}
		if found != 0 {
			return 0
		}
		found = offset
	}
	return found
}

func allWaitingAt(parked []unsafe.Pointer, offset uintptr) bool {
	for _, g := range parked {
		if goroutineStatusAt(g, offset) != goroutineWaiting {
			return false
		}
	}
	return true
}

func (w *epollWorker) waitsForCPU() bool {
	offset, g := goroutineStatusOffset.Load(), atomic.LoadPointer(&w.loopGoroutine)
	if offset == 0 || g == nil {
		return false
	}
	switch goroutineStatusAt(g, offset) {
	case goroutineRunnable, goroutineCopyStack, goroutinePreempted:
		return true
	}
	return false
}
