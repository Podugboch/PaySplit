package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func mustRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	return httptest.NewRequest(http.MethodGet, target, nil)
}

func TestRateLimiterTokenBucket(t *testing.T) {
	l := NewRateLimiter(1, 2) // 1 rps, burst 2
	now := time.Now()
	l.now = func() time.Time { return now }

	if !l.Allow("k") {
		t.Fatal("first request should be allowed")
	}
	if !l.Allow("k") {
		t.Fatal("second request should be allowed within the burst")
	}
	if l.Allow("k") {
		t.Fatal("bucket should be empty")
	}
	if !l.Allow("other") {
		t.Fatal("buckets must be independent")
	}
	now = now.Add(time.Second)
	if !l.Allow("k") {
		t.Fatal("token should refill after a second")
	}
}

func TestRateLimiterSweep(t *testing.T) {
	l := NewRateLimiter(1, 1)
	now := time.Now()
	l.now = func() time.Time { return now }
	l.Allow("old")
	now = now.Add(time.Hour)
	l.Sweep(time.Minute)
	if len(l.buckets) != 0 {
		t.Fatalf("expected empty buckets, got %d", len(l.buckets))
	}
}

func TestPaginationBounds(t *testing.T) {
	req := mustRequest(t, "/?limit=1000&offset=5")
	limit, offset := ParsePagination(req, 20, 100)
	if limit != 100 || offset != 5 {
		t.Fatalf("limit=%d offset=%d", limit, offset)
	}
	req = mustRequest(t, "/?limit=-1&offset=-2")
	limit, offset = ParsePagination(req, 20, 100)
	if limit != 20 || offset != 0 {
		t.Fatalf("limit=%d offset=%d", limit, offset)
	}
}
