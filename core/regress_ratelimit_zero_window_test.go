//go:build linux && amd64

package core

import (
	"testing"
	"time"
)

func TestRateLimitRuleWithZeroWindowStillLimits(t *testing.T) {
	rle := NewRateLimitEngine()
	defer rle.Stop()
	rle.AddRule(RateLimitRule{Path: "/login", MaxReqs: 1, BlockFor: time.Minute})
	if ok, _, _ := rle.Check("203.0.113.9", "/login"); !ok {
		t.Fatal("first request must be allowed")
	}
	if ok, _, _ := rle.Check("203.0.113.9", "/login"); ok {
		t.Fatal("a rule with no Window never limited")
	}
}
