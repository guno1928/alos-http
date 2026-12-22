//go:build linux && amd64

package core

import (
	"strconv"
	"testing"
	"time"
)

func TestResponseCacheOverflowEvictionScales(t *testing.T) {
	rc := NewResponseCache(CacheConfig{MaxEntries: 1000, SweepInterval: time.Hour})
	defer rc.Stop()
	const entries = 60000
	for i := 0; i < entries; i++ {
		rc.store.Store("k"+strconv.Itoa(i), &cachedResponse{storedAtNs: int64(entries - i), expiresAtNs: 1 << 62})
		rc.entries.Add(1)
	}
	start := time.Now()
	rc.evictOldest()
	elapsed := time.Since(start)
	if rc.Len() != 900 {
		t.Fatalf("len after eviction = %d, want 900", rc.Len())
	}
	if _, ok := rc.store.Load("k0"); !ok {
		t.Fatal("newest entry was evicted instead of the oldest")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("evicting %d entries took %v (quadratic sort)", entries, elapsed)
	}
}

func TestResponseCacheStaysWithinItsByteLimit(t *testing.T) {
	const bodySize, limit = 100 << 10, 4 << 20
	rc := NewResponseCache(CacheConfig{TTL: time.Hour, MaxTotalBytes: limit, SweepInterval: time.Hour})
	defer rc.Stop()
	body := make([]byte, bodySize)
	handler := func(_ *Request, resp *Response) { resp.Bytes(body) }
	for i := range 400 {
		rc.handle(handler, cReq("GET", "x", "/"+strconv.Itoa(i), ""), cResp())
		if held := rc.bytes.Load(); held > limit+2*bodySize {
			t.Fatalf("cache holds %d bytes after %d entries, limit %d", held, i, limit)
		}
	}
	waitForPool(t, "eviction to finish", func() bool { return !rc.evicting.Load() })
	rc.handle(handler, cReq("GET", "x", "/latest", ""), cResp())
	if _, ok := rc.store.Load(rc.key(cReq("GET", "x", "/latest", ""))); !ok {
		t.Fatal("a full cache never accepted new entries again")
	}
	rc.Purge()
	if rc.Len() != 0 || rc.bytes.Load() != 0 {
		t.Fatalf("after purge: %d entries, %d bytes", rc.Len(), rc.bytes.Load())
	}
}

func BenchmarkResponseCacheMissWhenFull(b *testing.B) {
	rc := NewResponseCache(CacheConfig{TTL: time.Hour, MaxEntries: 50_000, SweepInterval: time.Hour})
	defer rc.Stop()
	far := int64(1) << 62
	for i := range 50_000 {
		rc.store.Store("k"+strconv.Itoa(i), &cachedResponse{storedAtNs: int64(i), expiresAtNs: far})
		rc.entries.Add(1)
	}
	handler := func(_ *Request, resp *Response) { resp.String("x") }
	i := 0
	for b.Loop() {
		i++
		rc.handle(handler, cReq("GET", "x", "/"+strconv.Itoa(i), ""), cResp())
	}
}
