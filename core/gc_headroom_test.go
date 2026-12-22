//go:build linux && amd64

package core

import "testing"

func TestGCHeadroomRespectsConfigAndContainer(t *testing.T) {
	cases := []struct{ configured, container, want int64 }{
		{0, 0, gcDefaultHeadroom},
		{0, 80 << 20, 10 << 20},
		{0, 8 << 30, gcDefaultHeadroom},
		{128 << 20, 0, 128 << 20},
		{-1, 0, 0},
		{-1, 8 << 30, 0},
	}
	for _, tc := range cases {
		if got := gcHeadroomFor(tc.configured, tc.container); got != tc.want {
			t.Errorf("headroom(%d, container %d) = %d, want %d", tc.configured, tc.container, got, tc.want)
		}
	}
}

func TestGCContainerLimitParsing(t *testing.T) {
	for contents, want := range map[string]int64{"max\n": 0, "104857600\n": 100 << 20, "": 0, "junk": 0} {
		if got := cgroupMemoryLimit(contents); got != want {
			t.Errorf("limit(%q) = %d, want %d", contents, got, want)
		}
	}
}

func TestGCPercentGivesTheSameRoomAtAnyHeapSize(t *testing.T) {
	for live, want := range map[uint64]int{0: gcMaxPercent, 1 << 20: gcMaxPercent, 8 << 20: 400, 32 << 20: 100, 320 << 20: 10} {
		if got := gcPercentFor(32<<20, live); got != want {
			t.Errorf("percent for live %d = %d, want %d", live, got, want)
		}
	}
}

func TestGCHeadroomFollowsLoad(t *testing.T) {
	busy := func(prev gcReading) gcReading {
		prev.cycles += gcBusyCycles
		prev.allocated += 10 * gcQuietAllocBytes
		return prev
	}
	idle := gcReading{cycles: 5, allocated: 1, live: 8 << 20, percent: gcDefaultPercent}
	g := &gcHeadroom{bytes: 32 << 20}
	if got := g.decide(busy(idle), gcReading{}); got != gcDefaultPercent {
		t.Fatalf("first reading boosted to %d", got)
	}
	if got := g.decide(idle, idle); got != gcDefaultPercent {
		t.Fatalf("idle server boosted to %d", got)
	}
	loaded := busy(idle)
	if got := g.decide(loaded, idle); got != 400 {
		t.Fatalf("busy server got %d%%, want 400%%", got)
	}
	g.applied, loaded.percent = 400, 400
	grown := busy(loaded)
	grown.live = 9 << 20
	if got := g.decide(grown, loaded); got != 400 {
		t.Fatalf("small drift retuned to %d%%", got)
	}
	grown.live = 64 << 20
	if got := g.decide(grown, loaded); got != gcDefaultPercent {
		t.Fatalf("large live heap got %d%%, want the default", got)
	}
	quiet := loaded
	for range gcQuietChecks - 1 {
		if got := g.decide(quiet, quiet); got != 400 {
			t.Fatalf("dropped to %d%% before the quiet period ended", got)
		}
	}
	if got := g.decide(quiet, quiet); got != gcDefaultPercent {
		t.Fatalf("quiet server kept %d%%", got)
	}
}

func TestGCHeadroomLeavesUserSettingsAlone(t *testing.T) {
	last := gcReading{cycles: 1, live: 8 << 20, percent: gcDefaultPercent}
	cur := gcReading{cycles: 50, allocated: 1 << 30, live: 8 << 20, percent: gcDefaultPercent}
	limited, custom := cur, cur
	limited.limited = true
	custom.percent = 250
	for name, reading := range map[string]gcReading{"GOMEMLIMIT": limited, "custom percent": custom} {
		if got := (&gcHeadroom{bytes: 32 << 20}).decide(reading, last); got != gcDefaultPercent {
			t.Errorf("%s: boosted to %d", name, got)
		}
	}
	if got := (&gcHeadroom{}).decide(cur, last); got != gcDefaultPercent {
		t.Errorf("disabled tuner boosted to %d", got)
	}
}
