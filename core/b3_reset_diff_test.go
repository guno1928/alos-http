//go:build linux && amd64

package core

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"testing"
	"unsafe"

	"github.com/guno1928/turbo"
)

const (
	b3RandomCases   = 400
	b3MaxSliceLen   = 6
	b3MaxSliceSpare = 4
	b3MaxMapLen     = 4
	b3MaxStringLen  = 12
	b3SmallIntRange = 1 << 15
)

func b3ReferenceRequestReset(r *Request) {
	r.Method = ""
	r.Path = ""
	r.RawPath = ""
	r.Query = ""
	r.Proto = ""
	r.Host = ""
	r.RemoteAddr = ""
	clear(r.Headers)
	if cap(r.Headers) > 128 {
		r.Headers = make([][2]string, 0, 16)
	} else {
		r.Headers = r.Headers[:0]
	}
	r.Body = shrinkBuffer(r.Body, 1024)
	r.StreamID = 0
	r.IsH2 = false
	r.IsTLS = false
	r.TLSVersion = 0
	r.peerCerts = nil
	r.ja4 = ""
	r.peerAddr = ""
	for i := 0; i < r.ParamCount && i < len(r.Params); i++ {
		r.Params[i] = Param{}
	}
	r.ParamCount = 0
	r.StreamWriter = nil
	r.swFactory = nil
	r.h2Stream = nil
	r.bodyStream = nil
	r.conn = nil
	r.tlsReader = nil
	r.tlsWriter = nil
	r.hdrBuf = nil
	r.aliasesReadBuf = false
	r.ownedRemoteAddr = ""
	r.promoteBuf = nil
	r.promoteOff = 0
	r.hijacked = false
	r.h2WebSocket = false
	r.h2Tunnel = nil
	r.expect = h1ExpectNone
	r.trailers = nil
	r.allow = ""
	if r.headerCacheMask != 0 {
		b3ReferenceClearCachedHeaders(r)
	}
	r.server = nil
	r.attachConn = nil
	r.connTakenOver = false
	r.hijackReadBuf = nil
	r.queryParsed = false
	if len(r.queryCache) > 0 {
		clear(r.queryCache)
	}
	r.formParsed = false
	if len(r.formCache) > 0 {
		clear(r.formCache)
	}
	r.filesParsed = false
	if len(r.filesCache) > 0 {
		clear(r.filesCache)
	}
	r.cookiesParsed = false
	clear(r.cookiesCache)
	r.cookiesCache = r.cookiesCache[:0]
	r.ctx = nil
	r.finishContext()
	if len(r.store) > 0 {
		clear(r.store)
	}
}

func b3ReferenceClearCachedHeaders(r *Request) {
	mask := r.headerCacheMask
	if mask&headerCacheContentLength != 0 {
		r.cachedCL = ""
	}
	if mask&headerCacheConnection != 0 {
		r.cachedConn = ""
	}
	if mask&headerCacheTransferEncoding != 0 {
		r.cachedTE = ""
	}
	if mask&headerCacheHost != 0 {
		r.cachedHost = ""
	}
	if mask&headerCacheAcceptEncoding != 0 {
		r.cachedAE = ""
	}
	if mask&headerCacheOrigin != 0 {
		r.cachedOrigin = ""
	}
	if mask&headerCacheXForwardedFor != 0 {
		r.cachedXFF = ""
	}
	if mask&headerCacheXRealIP != 0 {
		r.cachedXRI = ""
	}
	if mask&headerCacheAuthorization != 0 {
		r.cachedAuth = ""
	}
	if mask&headerCacheUpgrade != 0 {
		r.cachedUpgrade = ""
	}
	if mask&headerCacheWSKey != 0 {
		r.cachedWSKey = ""
	}
	if mask&headerCacheWSVersion != 0 {
		r.cachedWSVer = ""
	}
	r.headerCacheMask = 0
}

func b3ReferenceH2StreamReset(s *H2Stream) {
	if s.bodyOwner != nil && s.bodyAccounted > 0 {
		s.bodyOwner.releaseConnBodyBytes(s.bodyConn, s.bodyAccounted)
	}
	s.bodyOwner = nil
	s.bodyConn = nil
	s.bodyAccounted = 0
	s.bodyAdmitted = 0
	s.ID = 0
	if s.State.Load() != StreamIdle {
		s.State.Store(StreamIdle)
	}
	if s.Window.Load() != 0 {
		s.Window.Store(0)
	}
	s.RecvWindow = 0
	s.Method = ""
	s.Path = ""
	s.RawPath = ""
	s.Query = ""
	s.Scheme = ""
	s.Auth = ""
	clear(s.Headers)
	if cap(s.Headers) > 128 {
		s.Headers = make([][2]string, 0, 16)
	} else {
		s.Headers = s.Headers[:0]
	}
	if cap(s.Body) <= h2BodyKeepCap {
		s.Body = s.Body[:0]
	} else {
		s.Body = nil
	}
	s.req.Body = nil
	s.headerBuf = shrinkBuffer(s.headerBuf, 4096)
	s.endStream = false
	s.Trailers = nil
	s.declaredLen = -1
	s.respOff = 0
	s.respHeadersSent = false
	s.stallBytes = 0
	s.stalledOff = 0
	s.handlerID = 0
	s.unpark()
	s.deadline = 0
	s.dispatchGen = 0
	s.wsTunnel = false
	s.abandoned = false
	s.abandonCounted = false
	s.conn = nil
	s.handler = nil
	s.route = nil
}

var b3InterfaceValues = map[reflect.Type]func() reflect.Value{
	reflect.TypeFor[StreamWriter]():        func() reflect.Value { return reflect.ValueOf(&epollH2StreamWriter{}) },
	reflect.TypeFor[net.Conn]():            func() reflect.Value { return reflect.ValueOf(&net.TCPConn{}) },
	reflect.TypeFor[context.Context]():     func() reflect.Value { return reflect.ValueOf(context.Background()) },
	reflect.TypeFor[streamWriterFactory](): func() reflect.Value { return reflect.ValueOf(&epollConn{}) },
	reflect.TypeFor[any]():                 func() reflect.Value { return reflect.ValueOf("stored-value") },
}

type b3Filler struct {
	t     *testing.T
	sizes map[uintptr]int
}

func b3Settable(v reflect.Value) reflect.Value {
	if v.CanSet() {
		return v
	}
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
}

func b3IsAtomicPointer(t reflect.Type) bool {
	return t.PkgPath() == "sync/atomic" && t.Kind() == reflect.Struct && t.NumField() > 0 && t.Field(t.NumField()-1).Type.Kind() == reflect.UnsafePointer
}

func b3String() string {
	n := 1 + turbo.Intn(b3MaxStringLen)
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + turbo.Intn(26))
	}
	return string(b)
}

func (f *b3Filler) fill(v reflect.Value, path string) {
	v = b3Settable(v)
	switch v.Kind() {
	case reflect.String:
		v.SetString(b3String())
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(1 + turbo.Intn(min(b3SmallIntRange, 1<<(v.Type().Bits()-2)))))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(uint64(1 + turbo.Intn(min(b3SmallIntRange, 1<<(v.Type().Bits()-2)))))
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			f.fill(v.Index(i), path+"["+strconv.Itoa(i)+"]")
		}
	case reflect.Struct:
		if b3IsAtomicPointer(v.Type()) {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).Type.Size() == 0 {
				continue
			}
			f.fill(v.Field(i), path+"."+v.Type().Field(i).Name)
		}
	case reflect.Slice:
		n := 1 + turbo.Intn(b3MaxSliceLen)
		spare := 1 + turbo.Intn(b3MaxSliceSpare)
		if forced, ok := f.sizes[v.UnsafeAddr()]; ok {
			n, spare = forced, 0
		}
		s := reflect.MakeSlice(v.Type(), n+spare, n+spare)
		for i := 0; i < n+spare; i++ {
			f.fill(s.Index(i), path+"["+strconv.Itoa(i)+"]")
		}
		v.Set(s.Slice(0, n))
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		for i := 0; i < 1+turbo.Intn(b3MaxMapLen); i++ {
			k := reflect.New(v.Type().Key()).Elem()
			f.fill(k, path+".key")
			e := reflect.New(v.Type().Elem()).Elem()
			f.fill(e, path+".value")
			m.SetMapIndex(k, e)
		}
		v.Set(m)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		if v.Type().Elem().Kind() != reflect.Struct {
			f.fill(v.Elem(), path+".*")
		}
	case reflect.Func:
		typ := v.Type()
		v.Set(reflect.MakeFunc(typ, func(args []reflect.Value) []reflect.Value {
			out := make([]reflect.Value, typ.NumOut())
			for i := range out {
				out[i] = reflect.Zero(typ.Out(i))
			}
			return out
		}))
	case reflect.Interface:
		gen, ok := b3InterfaceValues[v.Type()]
		if !ok {
			f.t.Fatalf("%s: no value generator for interface type %v; extend b3InterfaceValues", path, v.Type())
		}
		v.Set(gen())
	default:
		f.t.Fatalf("%s: no filler for kind %v (type %v); extend b3Filler", path, v.Kind(), v.Type())
	}
}

type b3Comparer struct {
	diff string
}

func (c *b3Comparer) fail(path, format string, args ...any) {
	if c.diff == "" {
		c.diff = path + ": " + fmt.Sprintf(format, args...)
	}
}

func (c *b3Comparer) equal(a, b reflect.Value, path string) {
	if c.diff != "" {
		return
	}
	if a.Kind() != b.Kind() {
		c.fail(path, "kind %v vs %v", a.Kind(), b.Kind())
	}
	switch a.Kind() {
	case reflect.String:
		if a.String() != b.String() {
			c.fail(path, "%q vs reference %q", a.String(), b.String())
		}
	case reflect.Bool:
		if a.Bool() != b.Bool() {
			c.fail(path, "%v vs reference %v", a.Bool(), b.Bool())
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if a.Int() != b.Int() {
			c.fail(path, "%d vs reference %d", a.Int(), b.Int())
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if a.Uint() != b.Uint() {
			c.fail(path, "%d vs reference %d", a.Uint(), b.Uint())
		}
	case reflect.UnsafePointer, reflect.Pointer, reflect.Chan, reflect.Func:
		if a.Pointer() != b.Pointer() {
			c.fail(path, "points to %#x, reference %#x", a.Pointer(), b.Pointer())
		}
	case reflect.Array:
		for i := 0; i < a.Len(); i++ {
			c.equal(a.Index(i), b.Index(i), path+"["+strconv.Itoa(i)+"]")
		}
	case reflect.Struct:
		for i := 0; i < a.NumField(); i++ {
			c.equal(a.Field(i), b.Field(i), path+"."+a.Type().Field(i).Name)
		}
	case reflect.Slice:
		if a.IsNil() != b.IsNil() || a.Len() != b.Len() || a.Cap() != b.Cap() {
			c.fail(path, "nil=%v len=%d cap=%d vs reference nil=%v len=%d cap=%d", a.IsNil(), a.Len(), a.Cap(), b.IsNil(), b.Len(), b.Cap())
			return
		}
		full, ref := a.Slice3(0, a.Cap(), a.Cap()), b.Slice3(0, b.Cap(), b.Cap())
		for i := 0; i < full.Len(); i++ {
			c.equal(full.Index(i), ref.Index(i), path+"[:cap]["+strconv.Itoa(i)+"]")
		}
	case reflect.Map:
		if a.IsNil() != b.IsNil() || a.Len() != b.Len() {
			c.fail(path, "nil=%v len=%d vs reference nil=%v len=%d", a.IsNil(), a.Len(), b.IsNil(), b.Len())
			return
		}
		for _, k := range a.MapKeys() {
			bv := b.MapIndex(k)
			if !bv.IsValid() {
				c.fail(path, "key %v missing from the reference", k)
				return
			}
			c.equal(a.MapIndex(k), bv, path+"["+k.String()+"]")
		}
	case reflect.Interface:
		if a.IsNil() != b.IsNil() {
			c.fail(path, "nil=%v vs reference nil=%v", a.IsNil(), b.IsNil())
			return
		}
		if a.IsNil() {
			return
		}
		if a.Elem().Type() != b.Elem().Type() {
			c.fail(path, "dynamic type %v vs reference %v", a.Elem().Type(), b.Elem().Type())
			return
		}
		c.equal(a.Elem(), b.Elem(), path+".(dyn)")
	default:
		c.fail(path, "no comparison for kind %v", a.Kind())
	}
}

func b3Diff(got, want any) string {
	c := &b3Comparer{}
	c.equal(reflect.ValueOf(got).Elem(), reflect.ValueOf(want).Elem(), reflect.TypeOf(got).Elem().Name())
	return c.diff
}

func b3Compare(t *testing.T, label string, got, want any) {
	t.Helper()
	if diff := b3Diff(got, want); diff != "" {
		t.Fatalf("%s: %s", label, diff)
	}
}

type b3Shape struct {
	headersCap   int
	bodyCap      int
	headerBufCap int
	paramCount   int
	mask         uint32
	fullMask     bool
	emptyMaps    bool
}

func b3RequestShapes() []b3Shape {
	return []b3Shape{
		{},
		{fullMask: true},
		{paramCount: -1},
		{paramCount: len(Request{}.Params)},
		{paramCount: len(Request{}.Params) + 3},
		{headersCap: 129},
		{headersCap: 128},
		{bodyCap: bufferShrinkThreshold + 1},
		{bodyCap: bufferShrinkThreshold},
		{mask: headerCacheHost | headerCacheContentLength},
		{emptyMaps: true},
	}
}

func b3FillRequest(t *testing.T, seed uint64, r *Request, shape b3Shape) {
	turbo.Seed(seed)
	f := &b3Filler{t: t, sizes: map[uintptr]int{}}
	if shape.headersCap > 0 {
		f.sizes[uintptr(unsafe.Pointer(&r.Headers))] = shape.headersCap
	}
	if shape.bodyCap > 0 {
		f.sizes[uintptr(unsafe.Pointer(&r.Body))] = shape.bodyCap
	}
	f.fill(reflect.ValueOf(r).Elem(), "Request")
	b3ShapeRequest(r, shape)
}

func b3ShapeRequest(r *Request, shape b3Shape) {
	switch {
	case shape.paramCount < 0:
		r.ParamCount = 0
	case shape.paramCount > 0:
		r.ParamCount = shape.paramCount
	}
	switch {
	case shape.fullMask:
		r.headerCacheMask = ^uint32(0)
	case shape.mask != 0:
		r.headerCacheMask = shape.mask
	}
	if shape.emptyMaps {
		clear(r.store)
		clear(r.queryCache)
		clear(r.formCache)
		clear(r.filesCache)
	}
}

func b3FillStream(t *testing.T, seed uint64, s *H2Stream, shape b3Shape) {
	turbo.Seed(seed)
	f := &b3Filler{t: t, sizes: map[uintptr]int{}}
	if shape.headersCap > 0 {
		f.sizes[uintptr(unsafe.Pointer(&s.Headers))] = shape.headersCap
	}
	if shape.bodyCap > 0 {
		f.sizes[uintptr(unsafe.Pointer(&s.Body))] = shape.bodyCap
	}
	if shape.headerBufCap > 0 {
		f.sizes[uintptr(unsafe.Pointer(&s.headerBuf))] = shape.headerBufCap
	}
	f.fill(reflect.ValueOf(s).Elem(), "H2Stream")
	b3ShapeRequest(&s.req, shape)
	if shape.emptyMaps {
		s.bodyAccounted = 0
	}
	if shape.paramCount < 0 {
		s.State.Store(StreamIdle)
		s.Window.Store(0)
	}
}

func b3Clone(dst, src reflect.Value) {
	dst = b3Settable(dst)
	switch src.Kind() {
	case reflect.Struct:
		for i := 0; i < src.NumField(); i++ {
			if src.Type().Field(i).Type.Size() == 0 {
				continue
			}
			b3Clone(dst.Field(i), b3Settable(src.Field(i)))
		}
	case reflect.Array:
		for i := 0; i < src.Len(); i++ {
			b3Clone(dst.Index(i), src.Index(i))
		}
	case reflect.Slice:
		if src.IsNil() {
			dst.SetZero()
			return
		}
		full := src.Slice3(0, src.Cap(), src.Cap())
		s := reflect.MakeSlice(src.Type(), src.Cap(), src.Cap())
		for i := 0; i < full.Len(); i++ {
			b3Clone(s.Index(i), full.Index(i))
		}
		dst.Set(s.Slice3(0, src.Len(), src.Cap()))
	case reflect.Map:
		if src.IsNil() {
			dst.SetZero()
			return
		}
		m := reflect.MakeMapWithSize(src.Type(), src.Len())
		iter := src.MapRange()
		for iter.Next() {
			m.SetMapIndex(iter.Key(), iter.Value())
		}
		dst.Set(m)
	default:
		dst.Set(src)
	}
}

func b3CheckRequest(t *testing.T, seed uint64, shape b3Shape) {
	t.Helper()
	var got, want Request
	b3FillRequest(t, seed, &got, shape)
	b3Clone(reflect.ValueOf(&want).Elem(), reflect.ValueOf(&got).Elem())
	b3Compare(t, "before Reset", &got, &want)
	got.Reset()
	b3ReferenceRequestReset(&want)
	b3Compare(t, "seed "+strconv.FormatUint(seed, 10), &got, &want)
}

func b3CheckStream(t *testing.T, seed uint64, shape b3Shape) {
	t.Helper()
	var got, want H2Stream
	b3FillStream(t, seed, &got, shape)
	b3Clone(reflect.ValueOf(&want).Elem(), reflect.ValueOf(&got).Elem())
	b3Compare(t, "before Reset", &got, &want)
	got.Reset()
	b3ReferenceH2StreamReset(&want)
	b3Compare(t, "seed "+strconv.FormatUint(seed, 10), &got, &want)
}

func TestB3RequestResetMatchesReference(t *testing.T) {
	for i, shape := range b3RequestShapes() {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			b3CheckRequest(t, uint64(i+1), shape)
		})
	}
}

func TestB3RequestResetMatchesReferenceRandom(t *testing.T) {
	seed := uint64(turbo.UnixNano())
	t.Logf("seed %d", seed)
	shapes := b3RequestShapes()
	for i := 0; i < b3RandomCases; i++ {
		b3CheckRequest(t, seed+uint64(i), shapes[i%len(shapes)])
	}
}

func TestB3H2StreamResetMatchesReference(t *testing.T) {
	shapes := append(b3RequestShapes(), b3Shape{headerBufCap: bufferShrinkThreshold + 1}, b3Shape{headerBufCap: bufferShrinkThreshold})
	for i, shape := range shapes {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			b3CheckStream(t, uint64(i+1), shape)
		})
	}
}

func TestB3H2StreamResetMatchesReferenceRandom(t *testing.T) {
	seed := uint64(turbo.UnixNano())
	t.Logf("seed %d", seed)
	shapes := b3RequestShapes()
	for i := 0; i < b3RandomCases; i++ {
		b3CheckStream(t, seed+uint64(i), shapes[i%len(shapes)])
	}
}

func b3RequireComparerCatchesClearedFields(t *testing.T, want any) {
	t.Helper()
	rv := reflect.ValueOf(want).Elem()
	checked := 0
	for i := 0; i < rv.NumField(); i++ {
		field := rv.Type().Field(i)
		if field.Type.Size() == 0 || b3IsAtomicPointer(field.Type) {
			continue
		}
		fv := rv.Field(i)
		staleSlot := field.Type.Kind() == reflect.Slice && fv.Cap() > 0 && fv.Slice3(0, fv.Cap(), fv.Cap()).Index(0).IsZero()
		if !fv.IsZero() && !staleSlot {
			continue
		}
		got := reflect.New(rv.Type())
		b3Clone(got.Elem(), rv)
		f := &b3Filler{t: t, sizes: map[uintptr]int{}}
		target := b3Settable(got.Elem().Field(i))
		if staleSlot {
			target = target.Slice3(0, target.Cap(), target.Cap()).Index(0)
		}
		f.fill(target, field.Name)
		if target.IsZero() {
			continue
		}
		if b3Diff(got.Interface(), want) == "" {
			t.Fatalf("the comparer did not notice %s.%s left uncleared", rv.Type().Name(), field.Name)
		}
		checked++
	}
	if checked == 0 {
		t.Fatalf("no cleared %s fields to check", rv.Type().Name())
	}
	t.Logf("%s: the comparer catches %d cleared fields", rv.Type().Name(), checked)
}

func TestB3ComparerCatchesEveryUnclearedField(t *testing.T) {
	var r Request
	b3FillRequest(t, 1, &r, b3Shape{fullMask: true})
	b3ReferenceRequestReset(&r)
	b3RequireComparerCatchesClearedFields(t, &r)
	var s H2Stream
	b3FillStream(t, 1, &s, b3Shape{fullMask: true})
	b3ReferenceH2StreamReset(&s)
	b3RequireComparerCatchesClearedFields(t, &s)
}

func TestB3ResetFillerReachesEveryField(t *testing.T) {
	var r Request
	b3FillRequest(t, 1, &r, b3Shape{})
	b3RequireNonZeroFields(t, reflect.ValueOf(&r).Elem(), "Request")
	var s H2Stream
	b3FillStream(t, 1, &s, b3Shape{})
	b3RequireNonZeroFields(t, reflect.ValueOf(&s).Elem(), "H2Stream")
}

func b3RequireNonZeroFields(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	for i := 0; i < v.NumField(); i++ {
		field := v.Type().Field(i)
		if field.Type.Size() == 0 {
			continue
		}
		fv := v.Field(i)
		if b3IsAtomicPointer(field.Type) {
			continue
		}
		if field.Type.Kind() == reflect.Struct && field.Type.PkgPath() != "sync/atomic" {
			b3RequireNonZeroFields(t, fv, path+"."+field.Name)
			continue
		}
		if fv.IsZero() {
			t.Fatalf("%s.%s was left zero by the filler", path, field.Name)
		}
	}
}
