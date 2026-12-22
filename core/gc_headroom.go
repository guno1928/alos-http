//go:build linux && amd64

package core

import (
	"math"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/guno1928/turbo"
)

const (
	gcDefaultHeadroom      = 32 << 20
	gcContainerShare       = 8
	gcDefaultPercent       = 100
	gcMaxPercent           = 3200
	gcCheckEvery           = 200 * time.Millisecond
	gcBusyCycles           = 2
	gcQuietAllocBytes      = 1 << 20
	gcQuietChecks          = 10
	gcRetuneRatio          = 4
	gcMetricCycles         = "/gc/cycles/total:gc-cycles"
	gcMetricAllocs         = "/gc/heap/allocs:bytes"
	gcMetricLive           = "/gc/heap/live:bytes"
	gcMetricPercent        = "/gc/gogc:percent"
	gcMetricLimit          = "/gc/gomemlimit:bytes"
	cgroupMemoryLimitFile  = "/sys/fs/cgroup/memory.max"
	cgroupMemoryLimitUnset = "max"
)

type gcReading struct {
	cycles, allocated, live, percent uint64
	limited                          bool
}

func readGC() gcReading {
	samples := []metrics.Sample{{Name: gcMetricCycles}, {Name: gcMetricAllocs}, {Name: gcMetricLive}, {Name: gcMetricPercent}, {Name: gcMetricLimit}}
	metrics.Read(samples)
	return gcReading{
		cycles:    samples[0].Value.Uint64(),
		allocated: samples[1].Value.Uint64(),
		live:      samples[2].Value.Uint64(),
		percent:   samples[3].Value.Uint64(),
		limited:   samples[4].Value.Uint64() < math.MaxInt64,
	}
}

type gcHeadroom struct {
	mu        sync.Mutex
	bytes     int64
	applied   int
	quiet     int
	checkedAt int64
	last      gcReading
}

var gcRoom gcHeadroom

func cgroupMemoryLimit(contents string) int64 {
	contents = strings.TrimSpace(contents)
	if contents == cgroupMemoryLimitUnset {
		return 0
	}
	limit, err := strconv.ParseInt(contents, 10, 64)
	if err != nil {
		return 0
	}
	return limit
}

func gcHeadroomFor(configured, containerLimit int64) int64 {
	if configured == 0 {
		configured = gcDefaultHeadroom
	}
	if containerLimit > 0 {
		configured = min(configured, containerLimit/gcContainerShare)
	}
	return max(configured, 0)
}

func (g *gcHeadroom) configure(configured int64) {
	contents, _ := os.ReadFile(cgroupMemoryLimitFile)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.bytes = gcHeadroomFor(configured, cgroupMemoryLimit(string(contents)))
	if _, set := os.LookupEnv("GOGC"); set {
		g.bytes = 0
	}
}

func gcPercentFor(headroom int64, live uint64) int {
	if live == 0 {
		return gcMaxPercent
	}
	return int(min(uint64(headroom)*100/live, gcMaxPercent))
}

func (g *gcHeadroom) tick() {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := turbo.UnixNano()
	if g.bytes == 0 && g.applied == 0 || now-g.checkedAt < int64(gcCheckEvery) {
		return
	}
	g.checkedAt = now
	cur, last := readGC(), g.last
	g.last = cur
	g.apply(g.decide(cur, last))
}

func (g *gcHeadroom) decide(cur, last gcReading) int {
	expected := uint64(gcDefaultPercent)
	if g.applied != 0 {
		expected = uint64(g.applied)
	}
	if cur.percent != expected || cur.limited || g.bytes == 0 {
		return gcDefaultPercent
	}
	if cur.allocated-last.allocated < gcQuietAllocBytes {
		g.quiet++
	} else {
		g.quiet = 0
	}
	if g.applied == 0 {
		if last.cycles == 0 || cur.cycles-last.cycles < gcBusyCycles {
			return gcDefaultPercent
		}
	} else if g.quiet >= gcQuietChecks {
		return gcDefaultPercent
	}
	want := gcPercentFor(g.bytes, cur.live)
	if drift := want - g.applied; g.applied != 0 && max(drift, -drift) < g.applied/gcRetuneRatio {
		return g.applied
	}
	return max(want, gcDefaultPercent)
}

func (g *gcHeadroom) apply(percent int) {
	if percent == gcDefaultPercent {
		if g.applied == 0 {
			return
		}
		if g.last.percent == uint64(g.applied) {
			debug.SetGCPercent(gcDefaultPercent)
			debug.FreeOSMemory()
		}
		g.applied, g.quiet = 0, 0
		return
	}
	if percent != g.applied {
		debug.SetGCPercent(percent)
		g.applied = percent
	}
}

func (g *gcHeadroom) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.last = readGC()
	g.apply(gcDefaultPercent)
}
