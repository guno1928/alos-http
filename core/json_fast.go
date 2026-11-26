//go:build linux && amd64

package core

import (
	"encoding"
	"encoding/json"
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/bytedance/sonic/encoder"
)

type jsonValueKind uint8

const (
	jsonKindUnsupported jsonValueKind = iota
	jsonKindString
	jsonKindInt8
	jsonKindInt16
	jsonKindInt32
	jsonKindInt64
	jsonKindUint8
	jsonKindUint16
	jsonKindUint32
	jsonKindUint64
	jsonKindBool
	jsonKindStruct
	jsonKindPointer
)

const (
	jsonFastMaxLeaves      = 8
	jsonFastMaxStringBytes = 96
	jsonWordBytes          = 8
	jsonWordScanMinBytes   = 3 * jsonWordBytes
	jsonWordOnes           = 0x0101010101010101
	jsonWordHighBits       = jsonWordOnes * 0x80
	jsonWordSpaces         = jsonWordOnes * jsonFirstPrintableByte
	jsonWordQuotes         = jsonWordOnes * '"'
	jsonWordSlashes        = jsonWordOnes * '\\'
	jsonLayoutProbeFirst   = 0x0123456789abcdef
	jsonLayoutProbeSecond  = 0x0fedcba987654321
	jsonPlanSlots          = 1024
	jsonPlanMaxUsed        = jsonPlanSlots / 2
	jsonPlanHashShift      = 5
	jsonTagOmitEmpty       = "omitempty"
	jsonTagSkip            = "-"
	jsonHexDigits          = "0123456789abcdef"
	jsonFirstPrintableByte = 0x20
)

type jsonValuePlan struct {
	kind            jsonValueKind
	fields          []jsonFieldPlan
	elem            *jsonValuePlan
	directStrings   []uintptr
	indirectStrings [][]uintptr
}

type jsonFieldPlan struct {
	offset    uintptr
	firstKey  string
	nextKey   string
	omitEmpty bool
	value     *jsonValuePlan
}

type jsonPlanTable struct {
	keys  [jsonPlanSlots]uintptr
	plans [jsonPlanSlots]*jsonValuePlan
	types [jsonPlanSlots]reflect.Type
	used  int
}

type jsonIfaceWords struct {
	typ  unsafe.Pointer
	data unsafe.Pointer
}

type jsonLayoutProbe struct {
	first  uint64
	second uint64
}

var (
	jsonUnsupportedPlan  = &jsonValuePlan{kind: jsonKindUnsupported}
	jsonPlans            atomic.Pointer[jsonPlanTable]
	jsonPlansMu          sync.Mutex
	jsonMarshalerType    = reflect.TypeFor[json.Marshaler]()
	jsonTextType         = reflect.TypeFor[encoding.TextMarshaler]()
	jsonIfaceLayoutKnown = jsonIfaceLayoutMatches()
)

func jsonIfaceOf(v *any) *jsonIfaceWords {
	return (*jsonIfaceWords)(unsafe.Pointer(v))
}

func jsonIfaceLayoutMatches() bool {
	if unsafe.Sizeof(any(nil)) != unsafe.Sizeof(jsonIfaceWords{}) {
		return false
	}
	target := &jsonLayoutProbe{first: jsonLayoutProbeFirst, second: jsonLayoutProbeSecond}
	var boxedPointer any = target
	words := jsonIfaceOf(&boxedPointer)
	if words.data != unsafe.Pointer(target) || uintptr(words.typ) != jsonTypeKey(reflect.TypeOf(boxedPointer)) {
		return false
	}
	var boxedValue any = *target
	words = jsonIfaceOf(&boxedValue)
	if words.data == nil || words.data == unsafe.Pointer(target) || uintptr(words.typ) != jsonTypeKey(reflect.TypeOf(boxedValue)) {
		return false
	}
	copied := (*jsonLayoutProbe)(words.data)
	return copied.first == jsonLayoutProbeFirst && copied.second == jsonLayoutProbeSecond
}

func jsonTypeHasPointers(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Chan, reflect.Func, reflect.UnsafePointer, reflect.Interface, reflect.String, reflect.Slice:
		return true
	case reflect.Array:
		return t.Len() > 0 && jsonTypeHasPointers(t.Elem())
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if jsonTypeHasPointers(t.Field(i).Type) {
				return true
			}
		}
	}
	return false
}

func jsonStructBoxedByReference(t reflect.Type) bool {
	if t.Size() == unsafe.Sizeof(uintptr(0)) && jsonTypeHasPointers(t) {
		return false
	}
	boxedZero := reflect.Zero(t).Interface()
	return jsonIfaceOf(&boxedZero).data != nil
}

func encodeJSONInto(dst *[]byte, v any) error {
	if plan := jsonFastPlanOf(&v); plan != nil {
		*dst = appendJSONBoxed(*dst, jsonIfaceOf(&v).data, plan)
		return nil
	}
	return encoder.EncodeInto(dst, v, sonicDefaultEncodeOptions)
}

func appendJSONFast(dst []byte, v any) ([]byte, bool) {
	plan := jsonFastPlanOf(&v)
	if plan == nil {
		return dst, false
	}
	return appendJSONBoxed(dst, jsonIfaceOf(&v).data, plan), true
}

func jsonFastPlanOf(v *any) *jsonValuePlan {
	key := uintptr(jsonIfaceOf(v).typ)
	if key == 0 || !jsonIfaceLayoutKnown {
		return nil
	}
	plan := jsonCachedPlan(key)
	if plan == nil {
		plan = jsonPlanBuild(reflect.TypeOf(*v), key)
	}
	if plan.kind == jsonKindUnsupported {
		return nil
	}
	if data := jsonIfaceOf(v).data; data != nil {
		stringBytes := plan.directStringBytes(data)
		if plan.indirectStrings != nil {
			stringBytes += plan.indirectStringBytes(data)
		}
		if stringBytes > jsonFastMaxStringBytes {
			return nil
		}
	}
	return plan
}

func (plan *jsonValuePlan) directStringBytes(data unsafe.Pointer) int {
	total := 0
	for _, offset := range plan.directStrings {
		total += len(*(*string)(unsafe.Add(data, offset)))
	}
	return total
}

func (plan *jsonValuePlan) indirectStringBytes(data unsafe.Pointer) int {
	total := 0
	for _, path := range plan.indirectStrings {
		total += jsonStringLenVia(data, path)
	}
	return total
}

func jsonStringLenVia(at unsafe.Pointer, path []uintptr) int {
	last := len(path) - 1
	for _, hop := range path[:last] {
		if at = *(*unsafe.Pointer)(unsafe.Add(at, hop)); at == nil {
			return 0
		}
	}
	return len(*(*string)(unsafe.Add(at, path[last])))
}

func (plan *jsonValuePlan) collectStrings(root *jsonValuePlan, hops []uintptr, base uintptr) {
	switch plan.kind {
	case jsonKindString:
		if len(hops) == 0 {
			root.directStrings = append(root.directStrings, base)
			return
		}
		root.indirectStrings = append(root.indirectStrings, append(slices.Clone(hops), base))
	case jsonKindStruct:
		for i := range plan.fields {
			plan.fields[i].value.collectStrings(root, hops, base+plan.fields[i].offset)
		}
	case jsonKindPointer:
		plan.elem.collectStrings(root, append(slices.Clone(hops), base), 0)
	}
}

func appendJSONBoxed(dst []byte, data unsafe.Pointer, plan *jsonValuePlan) []byte {
	if plan.kind != jsonKindPointer {
		return appendJSONAt(dst, data, plan)
	}
	if data == nil {
		return append(dst, "null"...)
	}
	return appendJSONAt(dst, data, plan.elem)
}

func jsonTypeKey(t reflect.Type) uintptr {
	return reflect.ValueOf(t).Pointer()
}

func (table *jsonPlanTable) find(key uintptr) (*jsonValuePlan, int) {
	at := int(key>>jsonPlanHashShift) & (jsonPlanSlots - 1)
	for {
		switch table.keys[at] {
		case key:
			return table.plans[at], at
		case 0:
			return nil, at
		}
		at = (at + 1) & (jsonPlanSlots - 1)
	}
}

func (table *jsonPlanTable) insert(key uintptr, t reflect.Type, plan *jsonValuePlan) {
	_, at := table.find(key)
	table.keys[at], table.plans[at], table.types[at] = key, plan, t
	table.used++
}

func (table *jsonPlanTable) full() bool {
	return table.used >= jsonPlanMaxUsed
}

func jsonCachedPlan(key uintptr) *jsonValuePlan {
	table := jsonPlans.Load()
	if table == nil {
		return nil
	}
	if plan, _ := table.find(key); plan != nil {
		return plan
	}
	if table.full() {
		return jsonUnsupportedPlan
	}
	return nil
}

func jsonPlanFor(t reflect.Type) *jsonValuePlan {
	key := jsonTypeKey(t)
	if plan := jsonCachedPlan(key); plan != nil {
		return plan
	}
	return jsonPlanBuild(t, key)
}

func jsonPlanBuild(t reflect.Type, key uintptr) *jsonValuePlan {
	jsonPlansMu.Lock()
	defer jsonPlansMu.Unlock()
	old := jsonPlans.Load()
	if old != nil {
		if plan, _ := old.find(key); plan != nil {
			return plan
		}
		if old.full() {
			return jsonUnsupportedPlan
		}
	}
	plan := jsonTopLevelPlan(t, jsonFastMaxLeaves)
	grown := new(jsonPlanTable)
	if old != nil {
		*grown = *old
	}
	grown.insert(key, t, plan)
	jsonPlans.Store(grown)
	return plan
}

func jsonTopLevelPlan(t reflect.Type, maxLeaves int) *jsonValuePlan {
	plan := buildJSONPlan(t, map[reflect.Type]struct{}{})
	if plan.kind == jsonKindStruct && !jsonStructBoxedByReference(t) {
		return jsonUnsupportedPlan
	}
	if plan.leafCount() > maxLeaves {
		return jsonUnsupportedPlan
	}
	switch plan.kind {
	case jsonKindUnsupported:
	case jsonKindPointer:
		plan.elem.collectStrings(plan, nil, 0)
	default:
		plan.collectStrings(plan, nil, 0)
	}
	return plan
}

func (plan *jsonValuePlan) leafCount() int {
	switch plan.kind {
	case jsonKindUnsupported:
		return 0
	case jsonKindPointer:
		return plan.elem.leafCount()
	case jsonKindStruct:
		leaves := 0
		for i := range plan.fields {
			leaves += plan.fields[i].value.leafCount()
		}
		return leaves
	}
	return 1
}

func jsonCustomMarshals(t reflect.Type) bool {
	if t.Implements(jsonMarshalerType) || t.Implements(jsonTextType) {
		return true
	}
	if t.Kind() == reflect.Pointer {
		return false
	}
	ptr := reflect.PointerTo(t)
	return ptr.Implements(jsonMarshalerType) || ptr.Implements(jsonTextType)
}

func buildJSONPlan(t reflect.Type, visiting map[reflect.Type]struct{}) *jsonValuePlan {
	if jsonCustomMarshals(t) {
		return jsonUnsupportedPlan
	}
	switch t.Kind() {
	case reflect.String:
		return &jsonValuePlan{kind: jsonKindString}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return jsonIntegerPlan(t.Size(), jsonKindInt8, jsonKindInt16, jsonKindInt32, jsonKindInt64)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return jsonIntegerPlan(t.Size(), jsonKindUint8, jsonKindUint16, jsonKindUint32, jsonKindUint64)
	case reflect.Bool:
		return &jsonValuePlan{kind: jsonKindBool}
	case reflect.Pointer:
		elem := buildJSONPlan(t.Elem(), visiting)
		if elem.kind == jsonKindUnsupported {
			return jsonUnsupportedPlan
		}
		return &jsonValuePlan{kind: jsonKindPointer, elem: elem}
	case reflect.Struct:
		return buildJSONStructPlan(t, visiting)
	}
	return jsonUnsupportedPlan
}

func jsonIntegerPlan(size uintptr, oneByte, twoBytes, fourBytes, eightBytes jsonValueKind) *jsonValuePlan {
	switch size {
	case 1:
		return &jsonValuePlan{kind: oneByte}
	case 2:
		return &jsonValuePlan{kind: twoBytes}
	case 4:
		return &jsonValuePlan{kind: fourBytes}
	case 8:
		return &jsonValuePlan{kind: eightBytes}
	}
	return jsonUnsupportedPlan
}

func buildJSONStructPlan(t reflect.Type, visiting map[reflect.Type]struct{}) *jsonValuePlan {
	if _, cyclic := visiting[t]; cyclic {
		return jsonUnsupportedPlan
	}
	visiting[t] = struct{}{}
	defer delete(visiting, t)
	plan := &jsonValuePlan{kind: jsonKindStruct}
	seen := make(map[string]struct{}, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if field.Anonymous {
			return jsonUnsupportedPlan
		}
		if !field.IsExported() {
			continue
		}
		name, omitEmpty, skip, ok := parseJSONFieldTag(field)
		if !ok {
			return jsonUnsupportedPlan
		}
		if skip {
			continue
		}
		if _, duplicate := seen[name]; duplicate {
			return jsonUnsupportedPlan
		}
		seen[name] = struct{}{}
		value := buildJSONPlan(field.Type, visiting)
		if value.kind == jsonKindUnsupported {
			return jsonUnsupportedPlan
		}
		key := `"` + name + `":`
		offset := field.Offset
		if field.Type.Size() == 0 {
			offset = 0
		}
		plan.fields = append(plan.fields, jsonFieldPlan{
			offset:    offset,
			firstKey:  key,
			nextKey:   "," + key,
			omitEmpty: omitEmpty,
			value:     value,
		})
	}
	return plan
}

func parseJSONFieldTag(field reflect.StructField) (name string, omitEmpty, skip, ok bool) {
	tag, tagged := field.Tag.Lookup("json")
	if !tagged {
		return field.Name, false, false, plainJSONName(field.Name)
	}
	if tag == jsonTagSkip {
		return "", false, true, true
	}
	name, options, _ := strings.Cut(tag, ",")
	if name == "" {
		name = field.Name
	}
	switch options {
	case "":
	case jsonTagOmitEmpty:
		omitEmpty = true
	default:
		return "", false, false, false
	}
	return name, omitEmpty, false, plainJSONName(name)
}

func plainJSONName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		if !letter && !digit && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func jsonIntAt(at unsafe.Pointer, kind jsonValueKind) int64 {
	switch kind {
	case jsonKindInt8:
		return int64(*(*int8)(at))
	case jsonKindInt16:
		return int64(*(*int16)(at))
	case jsonKindInt32:
		return int64(*(*int32)(at))
	}
	return *(*int64)(at)
}

func jsonUintAt(at unsafe.Pointer, kind jsonValueKind) uint64 {
	switch kind {
	case jsonKindUint8:
		return uint64(*(*uint8)(at))
	case jsonKindUint16:
		return uint64(*(*uint16)(at))
	case jsonKindUint32:
		return uint64(*(*uint32)(at))
	}
	return *(*uint64)(at)
}

func appendJSONAt(dst []byte, at unsafe.Pointer, plan *jsonValuePlan) []byte {
	switch plan.kind {
	case jsonKindString:
		return appendJSONString(dst, *(*string)(at))
	case jsonKindInt8, jsonKindInt16, jsonKindInt32, jsonKindInt64:
		return strconv.AppendInt(dst, jsonIntAt(at, plan.kind), 10)
	case jsonKindUint8, jsonKindUint16, jsonKindUint32, jsonKindUint64:
		return strconv.AppendUint(dst, jsonUintAt(at, plan.kind), 10)
	case jsonKindBool:
		return strconv.AppendBool(dst, *(*bool)(at))
	case jsonKindPointer:
		target := *(*unsafe.Pointer)(at)
		if target == nil {
			return append(dst, "null"...)
		}
		return appendJSONAt(dst, target, plan.elem)
	}
	return appendJSONStructAt(dst, at, plan)
}

func appendJSONStructAt(dst []byte, at unsafe.Pointer, plan *jsonValuePlan) []byte {
	dst = append(dst, '{')
	first := true
	for i := range plan.fields {
		field := &plan.fields[i]
		fieldAt := unsafe.Add(at, field.offset)
		if field.omitEmpty && jsonEmptyAt(fieldAt, field.value.kind) {
			continue
		}
		if first {
			dst = append(dst, field.firstKey...)
			first = false
		} else {
			dst = append(dst, field.nextKey...)
		}
		dst = appendJSONAt(dst, fieldAt, field.value)
	}
	return append(dst, '}')
}

func jsonEmptyAt(at unsafe.Pointer, kind jsonValueKind) bool {
	switch kind {
	case jsonKindString:
		return len(*(*string)(at)) == 0
	case jsonKindInt8, jsonKindInt16, jsonKindInt32, jsonKindInt64:
		return jsonIntAt(at, kind) == 0
	case jsonKindUint8, jsonKindUint16, jsonKindUint32, jsonKindUint64:
		return jsonUintAt(at, kind) == 0
	case jsonKindBool:
		return !*(*bool)(at)
	case jsonKindPointer:
		return *(*unsafe.Pointer)(at) == nil
	}
	return false
}

func appendJSONString(dst []byte, s string) []byte {
	if len(s) >= jsonWordScanMinBytes {
		return appendJSONLongString(dst, s)
	}
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= jsonFirstPrintableByte && c != '"' && c != '\\' {
			continue
		}
		dst = append(dst, s[start:i]...)
		start = i + 1
		dst = appendJSONEscaped(dst, c)
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}

func appendJSONLongString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	for {
		clean := jsonCleanPrefix(s)
		dst = append(dst, s[:clean]...)
		if clean == len(s) {
			return append(dst, '"')
		}
		dst = appendJSONEscaped(dst, s[clean])
		s = s[clean+1:]
	}
}

func jsonCleanPrefix(s string) int {
	base := unsafe.Pointer(unsafe.StringData(s))
	i := 0
	for ; i+jsonWordBytes <= len(s); i += jsonWordBytes {
		word := *(*uint64)(unsafe.Add(base, i))
		quote := word ^ jsonWordQuotes
		slash := word ^ jsonWordSlashes
		special := (word-jsonWordSpaces)&^word | (quote-jsonWordOnes)&^quote | (slash-jsonWordOnes)&^slash
		if special &= jsonWordHighBits; special != 0 {
			return i + bits.TrailingZeros64(special)/jsonWordBytes
		}
	}
	for ; i < len(s); i++ {
		if c := s[i]; c < jsonFirstPrintableByte || c == '"' || c == '\\' {
			return i
		}
	}
	return len(s)
}

func appendJSONEscaped(dst []byte, c byte) []byte {
	switch c {
	case '"', '\\':
		return append(dst, '\\', c)
	case '\n':
		return append(dst, '\\', 'n')
	case '\r':
		return append(dst, '\\', 'r')
	case '\t':
		return append(dst, '\\', 't')
	}
	return append(dst, '\\', 'u', '0', '0', jsonHexDigits[c>>4], jsonHexDigits[c&0xF])
}
