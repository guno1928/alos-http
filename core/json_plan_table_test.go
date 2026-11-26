//go:build linux && amd64

package core

import (
	"reflect"
	"sync"
	"testing"
)

const (
	jsonPlanTestCollisions = 5
	jsonPlanTestGoroutines = 16
	jsonPlanTestRounds     = 200
)

type jsonPlanTestFirst struct {
	A string `json:"a"`
}

type jsonPlanTestSecond struct {
	B int `json:"b"`
}

type jsonPlanTestThird struct {
	C bool `json:"c"`
	D uint `json:"d"`
}

type jsonPlanTestLate struct {
	E string `json:"e"`
}

func TestJSONPlanTableResolvesCollisions(t *testing.T) {
	table := new(jsonPlanTable)
	base := uintptr(7 << jsonPlanHashShift)
	stride := uintptr(jsonPlanSlots << jsonPlanHashShift)
	plans := make([]*jsonValuePlan, jsonPlanTestCollisions)
	for i := range plans {
		key := base + uintptr(i)*stride
		if plan, _ := table.find(key); plan != nil {
			t.Fatalf("key %d found before insertion", i)
		}
		plans[i] = &jsonValuePlan{kind: jsonKindInt64}
		table.insert(key, nil, plans[i])
	}
	for i := range plans {
		key := base + uintptr(i)*stride
		if plan, _ := table.find(key); plan != plans[i] {
			t.Fatalf("key %d resolved to the wrong plan", i)
		}
	}
	if plan, _ := table.find(base + uintptr(len(plans))*stride); plan != nil {
		t.Fatal("absent colliding key resolved to a plan")
	}
}

func TestJSONPlanTableWrapsAtEnd(t *testing.T) {
	table := new(jsonPlanTable)
	last := uintptr((jsonPlanSlots - 1) << jsonPlanHashShift)
	stride := uintptr(jsonPlanSlots << jsonPlanHashShift)
	first := &jsonValuePlan{kind: jsonKindInt64}
	second := &jsonValuePlan{kind: jsonKindBool}
	for i, plan := range []*jsonValuePlan{first, second} {
		key := last + uintptr(i)*stride
		table.insert(key, nil, plan)
	}
	if table.plans[0] != second {
		t.Fatal("second colliding key did not wrap to slot 0")
	}
	if plan, _ := table.find(last + stride); plan != second {
		t.Fatal("wrapped key not found")
	}
}

func TestJSONPlanForStopsGrowingWhenFull(t *testing.T) {
	saved := jsonPlans.Load()
	defer jsonPlans.Store(saved)
	full := new(jsonPlanTable)
	full.used = jsonPlanMaxUsed
	jsonPlans.Store(full)
	lateType := reflect.TypeFor[jsonPlanTestLate]()
	for range 3 {
		if plan := jsonPlanFor(lateType); plan != jsonUnsupportedPlan {
			t.Fatal("full table still produced a fast plan")
		}
	}
	if jsonPlans.Load() != full {
		t.Fatal("full table was replaced")
	}
	out, ok := appendJSONFast(nil, jsonPlanTestLate{E: "x"})
	if ok || len(out) != 0 {
		t.Fatalf("full table encoded on the fast path: %q", out)
	}
	var viaSonic []byte
	if err := encodeJSONInto(&viaSonic, jsonPlanTestLate{E: "x"}); err != nil || string(viaSonic) != `{"e":"x"}` {
		t.Fatalf("fallback output %q err %v", viaSonic, err)
	}
}

func TestJSONPlanForIsStableUnderConcurrency(t *testing.T) {
	saved := jsonPlans.Load()
	defer jsonPlans.Store(saved)
	jsonPlans.Store(nil)
	types := []reflect.Type{
		reflect.TypeFor[jsonPlanTestFirst](),
		reflect.TypeFor[jsonPlanTestSecond](),
		reflect.TypeFor[jsonPlanTestThird](),
		reflect.TypeFor[map[string]any](),
		reflect.TypeFor[[]int](),
	}
	seen := make([][]*jsonValuePlan, jsonPlanTestGoroutines)
	var wg sync.WaitGroup
	for g := range seen {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := make([]*jsonValuePlan, len(types))
			for round := 0; round < jsonPlanTestRounds; round++ {
				for i, typ := range types {
					plan := jsonPlanFor(typ)
					if got[i] != nil && got[i] != plan {
						t.Errorf("plan for %v changed between lookups", typ)
						return
					}
					got[i] = plan
				}
			}
			seen[g] = got
		}()
	}
	wg.Wait()
	for g := 1; g < len(seen); g++ {
		for i := range types {
			if seen[g] == nil || seen[0] == nil || seen[g][i] != seen[0][i] {
				t.Fatalf("goroutine %d saw a different plan for %v", g, types[i])
			}
		}
	}
	table := jsonPlans.Load()
	if table == nil {
		t.Fatal("no plan table was published")
	}
	if table.used != len(types) {
		t.Fatalf("table holds %d entries, want %d", table.used, len(types))
	}
	for i, wantFast := range []bool{true, true, true, false, false} {
		if fast := seen[0][i].kind != jsonKindUnsupported; fast != wantFast {
			t.Fatalf("%v fast=%v want %v", types[i], fast, wantFast)
		}
	}
}
