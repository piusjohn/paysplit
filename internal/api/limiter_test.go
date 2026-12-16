package api

import (
	"testing"
	"time"
)

func TestRateLimiterBlocksAfterLimitWithinWindow(t *testing.T) {
	limiter := newRateLimiter(2, time.Minute)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return current }

	if limiter.Exceeded("k") {
		t.Fatal("fresh key reported as exceeded")
	}
	limiter.Record("k")
	limiter.Record("k")
	if limiter.Exceeded("k") != true {
		t.Fatal("key at its limit was not reported as exceeded")
	}
	if limiter.Exceeded("other") {
		t.Fatal("limits leaked between keys")
	}

	current = current.Add(2 * time.Minute)
	if limiter.Exceeded("k") {
		t.Fatal("expired window still reported as exceeded")
	}
	limiter.Record("k")
	if limiter.Exceeded("k") {
		t.Fatal("new window started already exceeded")
	}
}

func TestRateLimiterRecordStartsNewWindowAfterExpiry(t *testing.T) {
	limiter := newRateLimiter(1, time.Minute)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return current }
	limiter.Record("k")
	if !limiter.Exceeded("k") {
		t.Fatal("first window should have reached its limit of one")
	}
	current = current.Add(61 * time.Second)
	if limiter.Exceeded("k") {
		t.Fatal("expired window is still reported as exceeded")
	}
	limiter.Record("k")
	if !limiter.Exceeded("k") {
		t.Fatal("recording after expiry did not start a fresh window")
	}
}

func TestRateLimiterNilAndEmptyKeysAreInert(t *testing.T) {
	var missing *rateLimiter
	if missing.Exceeded("k") {
		t.Fatal("nil limiter should never block")
	}
	missing.Record("k")
	limiter := newRateLimiter(1, time.Minute)
	limiter.Record("")
	if limiter.Exceeded("") {
		t.Fatal("empty key should never be tracked")
	}
}
