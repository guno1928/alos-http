//go:build linux && amd64

package core

import (
	"testing"
	"time"
)

func Test_GCR_g3b_4_RateLimitRuleMissesPathVariants(t *testing.T) {
	rle := NewRateLimitEngine()
	t.Cleanup(rle.Stop)
	rle.AddRule(RateLimitRule{Path: "/login", MaxReqs: 1, Window: time.Minute, BlockFor: time.Minute})
	if ok, _, _ := rle.Check("203.0.113.9", "/login"); !ok {
		t.Fatal("first request must be allowed")
	}
	if ok, _, _ := rle.Check("203.0.113.9", "/login"); ok {
		t.Fatal("second exact request must be limited")
	}
	for _, variant := range []string{"//login", "/./login", "/login/", "/%6cogin", "/Login", "/login;x=1", "/x/../login"} {
		if ok, _, _ := rle.Check("203.0.113.9", variant); ok {
			t.Errorf("variant %q evades the /login rule", variant)
		}
	}
}

func Test_GCR_g3b_5_PerIPConnLimiterKeysIPv6By128(t *testing.T) {
	limiter := newPerIPConnLimiter()
	t.Cleanup(limiter.Stop)
	const perIPLimit = 2
	granted := 0
	for _, remote := range []string{"[2001:db8:1:1::1]:4000", "[2001:db8:1:1::2]:4000", "[2001:db8:1:1::3]:4000", "[2001:db8:1:1::4]:4000"} {
		if limiter.acquire(extractIP(remote), perIPLimit) {
			granted++
		}
	}
	if granted > perIPLimit {
		t.Fatalf("one /64 holds %d slots with MaxConnsPerIP=%d (per-address keys)", granted, perIPLimit)
	}
}
