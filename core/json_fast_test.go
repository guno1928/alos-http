//go:build linux && amd64

package core

import (
	"bytes"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/bytedance/sonic/encoder"
	"github.com/guno1928/turbo"
)

const (
	jsonFastRandomRounds = 30000
	jsonFastMaxStringLen = 48
	jsonFastDiffContext  = 40
)

type jsonFastMessage struct {
	Message string `json:"message"`
}

type jsonFastThree struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

type jsonFastOptional struct {
	Count  uint32 `json:"count,omitempty"`
	Note   string `json:"note,omitempty"`
	Flag   bool   `json:"flag,omitempty"`
	Skip   string `json:"-"`
	hidden int
}

type jsonFastNamedString string

type jsonFastLevel int8

type jsonFastNamed struct {
	Status jsonFastNamedString `json:"status"`
	Level  jsonFastLevel       `json:"level"`
	Plain  uint64
}

type jsonFastInner struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type jsonFastOuter struct {
	Inner jsonFastInner `json:"inner"`
	Ref   *bool         `json:"ref"`
}

type jsonFastPointers struct {
	Inner *jsonFastMessage `json:"inner"`
	Opt   *int16           `json:"opt,omitempty"`
	Deep  **uint8          `json:"deep"`
}

type jsonFastEmpty struct{}

type jsonFastFour struct {
	A, B, C, D int
}

type jsonFastTextLevel int

func (l jsonFastTextLevel) MarshalText() ([]byte, error) { return []byte("level"), nil }

type jsonFastPointerMarshaler struct{ N int }

func (p *jsonFastPointerMarshaler) MarshalJSON() ([]byte, error) { return []byte(`"custom"`), nil }

type jsonFastRecursive struct {
	Next *jsonFastRecursive `json:"next"`
}

type jsonFastEmbedded struct {
	jsonFastMessage
	Extra int
}

func jsonFastUnsupportedValues() []any {
	return []any{
		map[string]string{"a": "b"},
		struct{ M map[string]int }{},
		struct{ I any }{I: 1},
		struct{ T time.Time }{},
		struct{ B []byte }{B: []byte("x")},
		struct{ F float64 }{F: 1.5},
		struct{ F float32 }{F: 1.5},
		struct{ S []string }{S: []string{"a"}},
		struct {
			N int `json:",string"`
		}{N: 1},
		struct {
			N int `json:"n,omitzero"`
		}{},
		struct {
			A int `json:"a+b"`
		}{},
		struct {
			A int `json:"sp ace"`
		}{},
		struct{ L jsonFastTextLevel }{},
		struct{ P jsonFastPointerMarshaler }{},
		&jsonFastRecursive{},
		jsonFastEmbedded{},
		jsonFastPointerShaped{},
		jsonFastTen{ID: 1, Name: "past the leaf limit"},
		&jsonFastTwelve{Zip: "past the leaf limit"},
		jsonFastWide{Name: "past the leaf limit"},
		[]any{1},
		[]string{"a"},
		[3]int{1, 2, 3},
		struct{ C chan int }{},
		struct{ U uintptr }{},
		struct{ C complex64 }{},
		[]byte("raw"),
		1.5,
		float32(1.5),
		math.NaN(),
		nil,
	}
}

func sonicReferenceEncode(v any) ([]byte, error) {
	var out []byte
	err := encoder.EncodeInto(&out, v, sonicDefaultEncodeOptions)
	return out, err
}

func requireJSONFastMatches(t *testing.T, v any) {
	t.Helper()
	plan := jsonPlanFor(reflect.TypeOf(v))
	if plan.kind == jsonKindUnsupported {
		t.Fatalf("fast path refused %T", v)
	}
	requireJSONMatchesSonic(t, v, appendJSONBoxed(nil, jsonIfaceOf(&v).data, plan))
	var public []byte
	if err := encodeJSONInto(&public, v); err != nil {
		t.Fatalf("encodeJSONInto failed for %T: %v", v, err)
	}
	requireJSONMatchesSonic(t, v, public)
}

func requireJSONMatchesSonic(t *testing.T, v any, got []byte) {
	t.Helper()
	want, err := sonicReferenceEncode(v)
	if err != nil {
		t.Fatalf("reference encoder failed for %T: %v", v, err)
	}
	if !bytes.Equal(got, want) {
		at := 0
		for at < len(got) && at < len(want) && got[at] == want[at] {
			at++
		}
		from := max(at-jsonFastDiffContext, 0)
		t.Fatalf("mismatch for %T at byte %d\n got: %q\nwant: %q", v, at,
			got[from:min(at+jsonFastDiffContext, len(got))], want[from:min(at+jsonFastDiffContext, len(want))])
	}
}

func jsonFastEdgeStrings() []string {
	return []string{
		"", "plain", "quote\"back\\slash", "ctl\x00\x01\x08\x0b\x0c\x1f\x7f", "nl\n\r\t",
		"<html>&'amp;'</html>", "sep\xe2\x80\xa8\xe2\x80\xa9", "utf8 \xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac \xf0\x9f\x98\x80",
		"bad\xff\xfe\xc0utf", "\xed\xa0\x80", "/slash", "trailing\\", "\"",
	}
}

func TestJSONFastMatchesSonicOnEdgeCases(t *testing.T) {
	for _, s := range jsonFastEdgeStrings() {
		requireJSONFastMatches(t, jsonFastMessage{Message: s})
		requireJSONFastMatches(t, &jsonFastMessage{Message: s})
		requireJSONFastMatches(t, s)
		requireJSONFastMatches(t, jsonFastNamedString(s))
		requireJSONFastMatches(t, jsonFastThree{ID: len(s), Name: s, Active: len(s)%2 == 0})
		requireJSONFastMatches(t, jsonFastNamed{Status: jsonFastNamedString(s), Level: jsonFastLevel(len(s))})
		requireJSONFastMatches(t, jsonFastOptional{hidden: 1, Note: s, Skip: s})
		requireJSONFastMatches(t, jsonFastOuter{Inner: jsonFastInner{Name: s}})
		requireJSONFastMatches(t, jsonFastPointers{Inner: &jsonFastMessage{Message: s}})
	}
	for _, n := range []int64{0, 1, -1, math.MaxInt64, math.MinInt64, math.MaxInt32, math.MinInt32, 255, -128, 127} {
		requireJSONFastMatches(t, n)
		requireJSONFastMatches(t, uint64(n))
		requireJSONFastMatches(t, int8(n))
		requireJSONFastMatches(t, uint16(n))
		requireJSONFastMatches(t, jsonFastThree{ID: int(n)})
		requireJSONFastMatches(t, jsonFastNamed{Level: jsonFastLevel(n), Plain: uint64(n)})
		requireJSONFastMatches(t, jsonFastOptional{Count: uint32(n)})
		requireJSONFastMatches(t, jsonFastOuter{Inner: jsonFastInner{ID: n}})
		narrow := int16(n)
		tiny := uint8(n)
		tinyPtr := &tiny
		requireJSONFastMatches(t, jsonFastPointers{Opt: &narrow, Deep: &tinyPtr})
	}
	yes, no := true, false
	var nilMessage *jsonFastMessage
	var nilDeep **uint8
	cases := []any{
		true, false, &yes, jsonFastEmpty{}, &jsonFastEmpty{}, nilMessage, nilDeep,
		jsonFastThree{}, &jsonFastThree{}, jsonFastOptional{}, &jsonFastOptional{Flag: true},
		jsonFastOuter{}, jsonFastOuter{Ref: &yes}, jsonFastOuter{Ref: &no},
		jsonFastPointers{}, &jsonFastPointers{},
	}
	for _, v := range cases {
		requireJSONFastMatches(t, v)
	}
}

func TestJSONFastLongStringsGoToSonic(t *testing.T) {
	fillers := map[string]string{
		"clean":        "The quick brown fox jumps over the lazy dog. ",
		"escaped":      "a\"b\\c\n\t\x01<>&\u2028\x7f",
		"invalid utf8": "ab\xff\xc0\xafcd\xed\xa0\x80",
	}
	lengths := []int{jsonWordScanMinBytes - 1, jsonWordScanMinBytes, jsonFastMaxStringBytes - 1, jsonFastMaxStringBytes, jsonFastMaxStringBytes + 1, 4096, 65536}
	for name, filler := range fillers {
		for _, length := range lengths {
			body := string(bytes.Repeat([]byte(filler), length/len(filler)+1)[:length])
			deep := &body
			values := []any{
				body, &body, &deep, jsonFastMessage{Message: body}, &jsonFastThree{ID: -7, Name: body, Active: true},
				jsonFastSix{ID: 1, Name: body, Email: body[:8], Role: body, Age: 2, Active: true},
				jsonFastHoldsPointerShaped{Before: 1, Shaped: jsonFastPointerShaped{Inner: &jsonFastMessage{Message: body}}, After: 2},
				&jsonFastPointerShaped{Inner: &jsonFastMessage{Message: body}},
				jsonFastOuter{Inner: jsonFastInner{ID: 3, Name: body}},
			}
			t.Run(name, func(t *testing.T) {
				for _, value := range values {
					requireJSONFastMatches(t, value)
					if _, kept := appendJSONFast(nil, value); kept && length > jsonFastMaxStringBytes {
						t.Fatalf("fast path kept %T holding a %d-byte string", value, length)
					}
				}
			})
		}
	}
	half := string(bytes.Repeat([]byte("x"), jsonFastMaxStringBytes/2))
	full := half + half
	for _, value := range []any{
		full, &full, jsonFastMessage{Message: full}, &jsonFastSix{Name: half, Role: half},
		jsonFastHoldsPointerShaped{Shaped: jsonFastPointerShaped{Inner: &jsonFastMessage{Message: full}}},
		jsonFastHoldsPointerShaped{}, (*jsonFastSix)(nil), jsonFastOuter{Inner: jsonFastInner{Name: full}},
	} {
		requireJSONFastMatches(t, value)
		if _, kept := appendJSONFast(nil, value); !kept {
			t.Fatalf("fast path gave up on %T holding at most the string limit", value)
		}
	}
	for _, value := range []any{
		full + "x", jsonFastMessage{Message: full + "x"}, &jsonFastSix{Name: half, Role: half, Email: "x"},
		jsonFastSix{Name: half, Email: half, Role: half},
		jsonFastHoldsPointerShaped{Shaped: jsonFastPointerShaped{Inner: &jsonFastMessage{Message: full + "x"}}},
		jsonFastOuter{Inner: jsonFastInner{Name: full + "x"}},
	} {
		requireJSONFastMatches(t, value)
		if _, kept := appendJSONFast(nil, value); kept {
			t.Fatalf("fast path kept %T holding more than the string limit", value)
		}
	}
}

func TestJSONFastEscapesAtEveryWordOffset(t *testing.T) {
	specials := []byte{'"', '\\', '\n', '\r', '\t', 0x00, 0x1f, 0x20, 0x21, 0x23, 0x5b, 0x5d, 0x7f, 0x80, 0xa2, 0xdc, 0xff}
	fills := []byte{'a', 0x20, 0x21, 0x23, 0x5d, 0x80, 0xff}
	for _, fill := range fills {
		for length := 1; length <= jsonWordScanMinBytes+2*jsonWordBytes+1; length++ {
			for at := 0; at < length; at++ {
				for _, special := range specials {
					body := bytes.Repeat([]byte{fill}, length)
					body[at] = special
					for _, encode := range []func([]byte, string) []byte{appendJSONString, appendJSONLongString} {
						value := jsonFastMessage{Message: string(body)}
						got := append(encode([]byte(`{"message":`), value.Message), '}')
						requireJSONMatchesSonic(t, value, got)
					}
					body[length-1] = '"'
					requireJSONFastMatches(t, jsonFastMessage{Message: string(body)})
					body[0] = 0x1f
					requireJSONFastMatches(t, jsonFastMessage{Message: string(body)})
				}
			}
		}
	}
}

func TestJSONFastFallsBackForUnsupportedTypes(t *testing.T) {
	for _, v := range jsonFastUnsupportedValues() {
		if out, ok := appendJSONFast(nil, v); ok {
			t.Fatalf("fast path accepted %T and produced %q", v, out)
		}
		want, wantErr := sonicReferenceEncode(v)
		got := []byte("prefix")
		err := encodeJSONInto(&got, v)
		if (err != nil) != (wantErr != nil) {
			t.Fatalf("%T: error %v, reference error %v", v, err, wantErr)
		}
		if err == nil && !bytes.Equal(got, append([]byte("prefix"), want...)) {
			t.Fatalf("%T: got %q want prefix+%q", v, got, want)
		}
	}
}

var jsonFastInterestingBytes = []byte("\"\\\n\r\t\x00\x1f\x7f<>&/\xff\xc0\xe2\x80\xa8\xc3\xa9")

func jsonFastRandomString() string {
	n := turbo.Intn(jsonFastMaxStringLen)
	out := make([]byte, n)
	for i := range out {
		switch turbo.Intn(4) {
		case 0:
			out[i] = jsonFastInterestingBytes[turbo.Intn(len(jsonFastInterestingBytes))]
		case 1:
			out[i] = byte(turbo.Intn(256))
		default:
			out[i] = byte('a' + turbo.Intn(26))
		}
	}
	return string(out)
}

func jsonFastFill(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(jsonFastRandomString())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if turbo.Intn(3) != 0 {
			v.SetInt(int64(turbo.Uint64()) >> (64 - v.Type().Bits()))
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if turbo.Intn(3) != 0 {
			v.SetUint(turbo.Uint64() >> (64 - v.Type().Bits()))
		}
	case reflect.Bool:
		v.SetBool(turbo.Intn(2) == 0)
	case reflect.Pointer:
		if turbo.Intn(3) == 0 {
			return
		}
		v.Set(reflect.New(v.Type().Elem()))
		jsonFastFill(v.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if field := v.Field(i); field.CanSet() {
				jsonFastFill(field)
			}
		}
	}
}

func TestJSONFastMatchesSonicOnRandomValues(t *testing.T) {
	seed := turbo.Uint64()
	turbo.Seed(seed)
	t.Logf("seed %d", seed)
	types := []reflect.Type{
		reflect.TypeFor[jsonFastMessage](), reflect.TypeFor[jsonFastThree](), reflect.TypeFor[jsonFastOptional](),
		reflect.TypeFor[jsonFastNamed](), reflect.TypeFor[jsonFastOuter](), reflect.TypeFor[jsonFastPointers](),
		reflect.TypeFor[*jsonFastThree](), reflect.TypeFor[string](), reflect.TypeFor[int64](), reflect.TypeFor[uint8](),
	}
	for round := 0; round < jsonFastRandomRounds; round++ {
		holder := reflect.New(types[round%len(types)])
		jsonFastFill(holder.Elem())
		requireJSONFastMatches(t, holder.Elem().Interface())
		requireJSONFastMatches(t, holder.Interface())
	}
}

func FuzzJSONFastMatchesSonic(f *testing.F) {
	f.Add("hello", "wor\"ld", int64(-7), uint64(9), true)
	f.Add("\xe2\x80\xa8<&>", "\xff\x00", int64(math.MinInt64), uint64(math.MaxUint64), false)
	f.Fuzz(func(t *testing.T, a, b string, i int64, u uint64, flag bool) {
		requireJSONFastMatches(t, jsonFastMessage{Message: a})
		requireJSONFastMatches(t, jsonFastThree{ID: int(i), Name: a, Active: flag})
		requireJSONFastMatches(t, jsonFastOptional{Count: uint32(u), Note: b, Flag: flag})
		requireJSONFastMatches(t, jsonFastNamed{Status: jsonFastNamedString(b), Level: jsonFastLevel(i), Plain: u})
		requireJSONFastMatches(t, jsonFastOuter{Inner: jsonFastInner{ID: i, Name: a}, Ref: &flag})
	})
}

func TestJSONMarshalEntryPointsUseSameBytes(t *testing.T) {
	for _, value := range []any{
		jsonFastThree{ID: 7, Name: "n\"x", Active: true},
		struct {
			Scores []float64 `json:"scores"`
			Label  string    `json:"label"`
		}{Scores: []float64{0.25, 3}, Label: "fallback"},
	} {
		want, err := sonicReferenceEncode(value)
		if err != nil {
			t.Fatal(err)
		}
		var resp Response
		if err := resp.JSONMarshal(value); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(resp.body, want) {
			t.Fatalf("JSONMarshal: got %q want %q", resp.body, want)
		}
		j := AcquireJSON()
		if got := j.Marshal(value); !bytes.Equal(got, want) {
			t.Fatalf("Marshal: got %q want %q", got, want)
		}
		got, err := j.MarshalInto(value)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("MarshalInto: got %q err %v want %q", got, err, want)
		}
		j.Release()
	}
	var resp Response
	if err := resp.JSONMarshal(math.Inf(1)); err == nil {
		t.Fatal("JSONMarshal accepted a non-finite float")
	}
}

func TestJSONFastEncodesWithoutAllocating(t *testing.T) {
	buf := make([]byte, 0, 256)
	var value any = jsonFastThree{ID: 42, Name: "Ada Lovelace", Active: true}
	allocs := testing.AllocsPerRun(200, func() {
		buf, _ = appendJSONFast(buf[:0], value)
	})
	if allocs != 0 {
		t.Fatalf("fast path allocated %.1f times per encode", allocs)
	}
}

type jsonFastSix struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Role   string `json:"role"`
	Age    int    `json:"age"`
	Active bool   `json:"active"`
}

type jsonFastEight struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Role   string `json:"role"`
	Age    int    `json:"age"`
	Active bool   `json:"active"`
	Score  uint32 `json:"score"`
	City   string `json:"city"`
}

type jsonFastTen struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Role    string `json:"role"`
	Age     int    `json:"age"`
	Active  bool   `json:"active"`
	Score   uint32 `json:"score"`
	City    string `json:"city"`
	Country string `json:"country"`
	Visits  int    `json:"visits"`
}

type jsonFastTwelve struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Role    string `json:"role"`
	Age     int    `json:"age"`
	Active  bool   `json:"active"`
	Score   uint32 `json:"score"`
	City    string `json:"city"`
	Country string `json:"country"`
	Visits  int    `json:"visits"`
	Zip     string `json:"zip"`
	Level   int8   `json:"level"`
}

var (
	jsonFastBenchEight  any = jsonFastEight{ID: 42, Name: "Ada Lovelace", Email: "ada@example.test", Role: "admin", Age: 36, Active: true, Score: 9001, City: "London"}
	jsonFastBenchTen    any = jsonFastTen{ID: 42, Name: "Ada Lovelace", Email: "ada@example.test", Role: "admin", Age: 36, Active: true, Score: 9001, City: "London", Country: "United Kingdom", Visits: 1815}
	jsonFastBenchTwelve any = jsonFastTwelve{ID: 42, Name: "Ada Lovelace", Email: "ada@example.test", Role: "admin", Age: 36, Active: true, Score: 9001, City: "London", Country: "United Kingdom", Visits: 1815, Zip: "W1U 6TU", Level: 7}
)

var (
	jsonFastBenchSmall any = jsonFastMessage{Message: "Hello, World!"}
	jsonFastBenchTwo   any = jsonFastInner{ID: 42, Name: "Ada Lovelace"}
	jsonFastBenchThree any = jsonFastThree{ID: 42, Name: "Ada Lovelace", Active: true}
	jsonFastBenchSix   any = jsonFastSix{ID: 42, Name: "Ada Lovelace", Email: "ada@example.test", Role: "admin", Age: 36, Active: true}
	jsonFastBenchSixAt any = &jsonFastSix{ID: 42, Name: "Ada Lovelace", Email: "ada@example.test", Role: "admin", Age: 36, Active: true}
	jsonFastBenchWide  any = jsonFastWide{I8: -8, Name: "Ada Lovelace", I16: 1600, U8: 8, I32: 320000, Flag: true, U16: 16, I64: 64, U32: 32, Note: "note", U64: 640000, I: 42, Inner: jsonFastInner{ID: 7, Name: "inner"}}
	jsonFastBenchLong  any = jsonFastInner{ID: 42, Name: string(bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog. "), 91))}
	jsonFastBenchBuf   []byte
	jsonFastBenchSink  int
)

func jsonFastBenchEncodeNew(v any) int {
	jsonFastBenchBuf = jsonFastBenchBuf[:0]
	_ = encodeJSONInto(&jsonFastBenchBuf, v)
	return len(jsonFastBenchBuf)
}

func jsonFastBenchEncodeSonic(v any) int {
	jsonFastBenchBuf = jsonFastBenchBuf[:0]
	_ = encoder.EncodeInto(&jsonFastBenchBuf, v, sonicDefaultEncodeOptions)
	return len(jsonFastBenchBuf)
}

func BenchmarkJSONEncode(b *testing.B) {
	inputs := []struct {
		name  string
		value *any
	}{
		{"one", &jsonFastBenchSmall}, {"two", &jsonFastBenchTwo}, {"three", &jsonFastBenchThree}, {"six", &jsonFastBenchSix},
		{"sixptr", &jsonFastBenchSixAt}, {"eight", &jsonFastBenchEight}, {"ten", &jsonFastBenchTen},
		{"twelve", &jsonFastBenchTwelve}, {"wide", &jsonFastBenchWide}, {"long4k", &jsonFastBenchLong},
	}
	for _, in := range inputs {
		b.Run(in.name+"/new", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				jsonFastBenchSink += jsonFastBenchEncodeNew(*in.value)
			}
		})
		b.Run(in.name+"/sonic", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				jsonFastBenchSink += jsonFastBenchEncodeSonic(*in.value)
			}
		})
	}
}
