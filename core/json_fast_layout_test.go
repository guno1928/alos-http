//go:build linux && amd64

package core

import (
	"bytes"
	"math"
	"reflect"
	"runtime"
	"testing"

	"github.com/guno1928/turbo"
)

const (
	jsonLayoutRandomRounds = 20000
	jsonLayoutChurnRounds  = 4000
	jsonLayoutChurnEveryGC = 97
	jsonLayoutChurnKept    = 64
)

type jsonFastWide struct {
	I8     int8           `json:"i8"`
	Name   string         `json:"name"`
	I16    int16          `json:"i16"`
	U8     uint8          `json:"u8"`
	I32    int32          `json:"i32"`
	Flag   bool           `json:"flag"`
	U16    uint16         `json:"u16"`
	I64    int64          `json:"i64,omitempty"`
	U32    uint32         `json:"u32,omitempty"`
	Note   string         `json:"note,omitempty"`
	U64    uint64         `json:"u64"`
	I      int            `json:"i"`
	U      uint           `json:"u,omitempty"`
	Tiny   int8           `json:"tiny,omitempty"`
	Off    bool           `json:"off,omitempty"`
	Ref    *jsonFastInner `json:"ref,omitempty"`
	Inner  jsonFastInner  `json:"inner"`
	hidden uint16
	Skip   *int            `json:"-"`
	Deep   **jsonFastThree `json:"deep"`
}

type jsonFastPointerShaped struct {
	Inner *jsonFastMessage `json:"inner"`
}

type jsonFastHoldsPointerShaped struct {
	Before int8                  `json:"before"`
	Shaped jsonFastPointerShaped `json:"shaped"`
	After  uint16                `json:"after"`
}

type jsonFastTrailingEmpty struct {
	ID      int32         `json:"id"`
	Nothing jsonFastEmpty `json:"nothing"`
}

type jsonFastOnlyEmpty struct {
	Nothing jsonFastEmpty `json:"nothing"`
	Also    jsonFastEmpty `json:"also"`
}

type jsonFastOneWord struct {
	N int64 `json:"n"`
}

type jsonFastFive struct {
	Outer jsonFastOuter
	More  jsonFastInner
}

func requireJSONPlanMatches(t *testing.T, v any) {
	t.Helper()
	plan := jsonTopLevelPlan(reflect.TypeOf(v), math.MaxInt)
	if plan.kind == jsonKindUnsupported {
		t.Fatalf("uncapped plan refused %T", v)
	}
	requireJSONMatchesSonic(t, v, appendJSONBoxed(nil, jsonIfaceOf(&v).data, plan))
	var public []byte
	if err := encodeJSONInto(&public, v); err != nil {
		t.Fatalf("encodeJSONInto failed for %T: %v", v, err)
	}
	requireJSONMatchesSonic(t, v, public)
}

func jsonLayoutTypes() []reflect.Type {
	return []reflect.Type{
		reflect.TypeFor[jsonFastWide](), reflect.TypeFor[jsonFastFour](), reflect.TypeFor[jsonFastSix](),
		reflect.TypeFor[jsonFastHoldsPointerShaped](), reflect.TypeFor[jsonFastTrailingEmpty](),
		reflect.TypeFor[jsonFastOnlyEmpty](), reflect.TypeFor[jsonFastOneWord](), reflect.TypeFor[jsonFastFive](),
		reflect.TypeFor[*jsonFastWide](), reflect.TypeFor[**jsonFastWide](), reflect.TypeFor[*jsonFastPointerShaped](),
		reflect.TypeFor[int8](), reflect.TypeFor[int16](), reflect.TypeFor[int32](), reflect.TypeFor[uint16](),
		reflect.TypeFor[uint32](), reflect.TypeFor[uint64](), reflect.TypeFor[uint](), reflect.TypeFor[bool](),
	}
}

func TestJSONFastIfaceLayoutIsKnown(t *testing.T) {
	if !jsonIfaceLayoutKnown {
		t.Fatal("the interface layout self-check failed, so every encode falls back to sonic")
	}
}

func TestJSONFastBoxedDirectlyStructFallsBackByValueOnly(t *testing.T) {
	message := &jsonFastMessage{Message: "boxed"}
	for _, shaped := range []jsonFastPointerShaped{{}, {Inner: message}} {
		if out, ok := appendJSONFast(nil, shaped); ok {
			t.Fatalf("fast path accepted a struct stored directly in the interface and produced %q", out)
		}
		want, err := sonicReferenceEncode(shaped)
		if err != nil {
			t.Fatal(err)
		}
		var got []byte
		if err := encodeJSONInto(&got, shaped); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("by value: got %q err %v want %q", got, err, want)
		}
		requireJSONFastMatches(t, &shaped)
		requireJSONFastMatches(t, jsonFastHoldsPointerShaped{Before: -3, Shaped: shaped, After: 9})
		requireJSONFastMatches(t, &jsonFastHoldsPointerShaped{Before: 4, Shaped: shaped, After: math.MaxUint16})
		requireJSONPlanMatches(t, &shaped)
	}
}

func TestJSONFastStructBoxingRule(t *testing.T) {
	byReference := []reflect.Type{
		reflect.TypeFor[jsonFastOneWord](), reflect.TypeFor[jsonFastEmpty](), reflect.TypeFor[jsonFastOnlyEmpty](),
		reflect.TypeFor[jsonFastMessage](), reflect.TypeFor[jsonFastWide](), reflect.TypeFor[jsonFastTrailingEmpty](),
		reflect.TypeFor[struct{ B bool }](), reflect.TypeFor[struct{ N uint32 }](),
	}
	for _, typ := range byReference {
		if !jsonStructBoxedByReference(typ) {
			t.Fatalf("%v is boxed by reference but was classified as stored directly", typ)
		}
	}
	direct := []reflect.Type{
		reflect.TypeFor[jsonFastPointerShaped](), reflect.TypeFor[struct{ P *int }](),
		reflect.TypeFor[struct{ M map[string]int }](), reflect.TypeFor[struct{ S jsonFastPointerShaped }](),
		reflect.TypeFor[struct {
			E jsonFastEmpty
			P *int
		}](),
		reflect.TypeFor[struct{ A [1]*int }](),
	}
	for _, typ := range direct {
		if jsonStructBoxedByReference(typ) {
			t.Fatalf("%v is stored directly in the interface but was classified as boxed by reference", typ)
		}
	}
}

func TestJSONFastMatchesSonicOnWideEdgeValues(t *testing.T) {
	inner := &jsonFastInner{ID: math.MinInt64, Name: "inner"}
	three := &jsonFastThree{ID: -1, Name: "deep", Active: true}
	skipped := 5
	edges := []jsonFastWide{
		{},
		{I8: math.MinInt8, I16: math.MinInt16, I32: math.MinInt32, I64: math.MinInt64, I: math.MinInt64, Tiny: -1},
		{I8: math.MaxInt8, I16: math.MaxInt16, I32: math.MaxInt32, I64: math.MaxInt64, I: math.MaxInt64, Tiny: 1},
		{U8: math.MaxUint8, U16: math.MaxUint16, U32: math.MaxUint32, U64: math.MaxUint64, U: math.MaxUint64},
		{Name: "n", Note: "note", Flag: true, Off: true, Ref: inner, Inner: *inner, hidden: 7, Skip: &skipped, Deep: &three},
		{Deep: new(*jsonFastThree)},
	}
	for i := range edges {
		requireJSONPlanMatches(t, edges[i])
		requireJSONPlanMatches(t, &edges[i])
		wide := &edges[i]
		requireJSONPlanMatches(t, &wide)
	}
	var nilWide *jsonFastWide
	for _, v := range []any{
		nilWide, &nilWide, jsonFastFour{A: 1, B: -2, C: 3, D: -4}, &jsonFastFour{},
		jsonFastTrailingEmpty{ID: -9}, &jsonFastTrailingEmpty{}, jsonFastOnlyEmpty{}, &jsonFastOnlyEmpty{},
		jsonFastOneWord{N: math.MinInt64}, &jsonFastOneWord{N: 1}, jsonFastFive{}, &jsonFastFive{More: *inner},
		int8(math.MinInt8), int16(math.MinInt16), int32(math.MinInt32), uint16(math.MaxUint16), uint32(math.MaxUint32),
		uint(math.MaxUint64), uint8(0), uint8(math.MaxUint8), int8(0),
	} {
		requireJSONPlanMatches(t, v)
	}
}

func TestJSONFastMatchesSonicOnRandomWideValues(t *testing.T) {
	seed := turbo.Uint64()
	turbo.Seed(seed)
	t.Logf("seed %d", seed)
	types := jsonLayoutTypes()
	for round := 0; round < jsonLayoutRandomRounds; round++ {
		holder := reflect.New(types[round%len(types)])
		jsonFastFill(holder.Elem())
		requireJSONPlanMatches(t, holder.Elem().Interface())
		requireJSONPlanMatches(t, holder.Interface())
	}
}

func TestJSONFastLeafLimitRoutesLargeStructsToSonic(t *testing.T) {
	eight := jsonFastEight{ID: 8, Name: "at the limit", City: "c"}
	requireJSONFastMatches(t, eight)
	requireJSONFastMatches(t, &eight)
	if leaves := jsonTopLevelPlan(reflect.TypeFor[jsonFastEight](), math.MaxInt).leafCount(); leaves != jsonFastMaxLeaves {
		t.Fatalf("jsonFastEight has %d leaves, want exactly the limit %d", leaves, jsonFastMaxLeaves)
	}
	ten := jsonFastTen{ID: 10, Name: "past the limit", Country: "x"}
	for _, value := range []any{ten, &ten} {
		if out, ok := appendJSONFast(nil, value); ok {
			t.Fatalf("fast path accepted %T past the leaf limit and produced %q", value, out)
		}
		requireJSONPlanMatches(t, value)
	}
}

func TestJSONFastSurvivesCollectionOfEncodedValues(t *testing.T) {
	seed := turbo.Uint64()
	turbo.Seed(seed)
	t.Logf("seed %d", seed)
	kept := make([][]byte, 0, jsonLayoutChurnKept)
	wants := make([][]byte, 0, jsonLayoutChurnKept)
	plan := jsonTopLevelPlan(reflect.TypeFor[*jsonFastWide](), math.MaxInt)
	if plan.kind == jsonKindUnsupported {
		t.Fatal("uncapped plan refused a wide struct pointer")
	}
	for round := 0; round < jsonLayoutChurnRounds; round++ {
		holder := reflect.New(reflect.TypeFor[jsonFastWide]())
		jsonFastFill(holder.Elem())
		value := holder.Interface()
		want, err := sonicReferenceEncode(value)
		if err != nil {
			t.Fatal(err)
		}
		got := appendJSONBoxed(nil, jsonIfaceOf(&value).data, plan)
		if len(kept) == jsonLayoutChurnKept {
			kept, wants = kept[:0], wants[:0]
		}
		kept, wants = append(kept, got), append(wants, want)
		if round%jsonLayoutChurnEveryGC == 0 {
			runtime.GC()
			for i := range kept {
				if !bytes.Equal(kept[i], wants[i]) {
					t.Fatalf("round %d: output %d changed after a collection: got %q want %q", round, i, kept[i], wants[i])
				}
			}
		}
	}
}

func TestJSONFastWideEncodesWithoutAllocating(t *testing.T) {
	inner := &jsonFastInner{ID: 3, Name: "inner"}
	wide := jsonFastWide{Name: "Ada Lovelace", I64: 9, Note: "note", Flag: true, Ref: inner, Inner: *inner}
	buf := make([]byte, 0, 1024)
	for name, value := range map[string]any{"value": wide, "pointer": &wide} {
		plan := jsonTopLevelPlan(reflect.TypeOf(value), math.MaxInt)
		allocs := testing.AllocsPerRun(200, func() {
			buf = appendJSONBoxed(buf[:0], jsonIfaceOf(&value).data, plan)
		})
		if allocs != 0 {
			t.Fatalf("%s: uncapped plan allocated %.1f times per encode", name, allocs)
		}
	}
	eight := jsonFastEight{ID: 8, Name: "Ada Lovelace", Email: "ada@example.test", City: "London"}
	for name, value := range map[string]any{"value": eight, "pointer": &eight} {
		allocs := testing.AllocsPerRun(200, func() {
			buf, _ = appendJSONFast(buf[:0], value)
		})
		if allocs != 0 {
			t.Fatalf("%s: fast path allocated %.1f times per encode", name, allocs)
		}
	}
}

func FuzzJSONFastWideMatchesSonic(f *testing.F) {
	f.Add("hello", "wor\"ld", int64(-7), uint64(9), true)
	f.Add("\xe2\x80\xa8<&>", "\xff\x00", int64(math.MinInt64), uint64(math.MaxUint64), false)
	f.Fuzz(func(t *testing.T, a, b string, i int64, u uint64, flag bool) {
		inner := jsonFastInner{ID: i, Name: b}
		three := &jsonFastThree{ID: int(u), Name: a, Active: !flag}
		wide := jsonFastWide{
			I8: int8(i), Name: a, I16: int16(i), U8: uint8(u), I32: int32(i), Flag: flag, U16: uint16(u), I64: i,
			U32: uint32(u), Note: b, U64: u, I: int(i), U: uint(u), Tiny: int8(u), Off: !flag, Inner: inner,
		}
		if flag {
			wide.Ref, wide.Deep = &inner, &three
		}
		requireJSONPlanMatches(t, wide)
		requireJSONPlanMatches(t, &wide)
		requireJSONFastMatches(t, jsonFastEight{ID: i, Name: a, Email: b, Role: a, Age: int(u), Active: flag, Score: uint32(u), City: b})
		requireJSONFastMatches(t, jsonFastHoldsPointerShaped{Before: int8(i), Shaped: jsonFastPointerShaped{Inner: &jsonFastMessage{Message: a}}, After: uint16(u)})
	})
}
