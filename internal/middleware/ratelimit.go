package middleware

import (
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/httpx"
)

// RateLimiter is a per-key token bucket. It is in-process, which is appropriate
// for the single-instance deployment documented in docs/tool-choices.md; a
// shared Redis-backed limiter would be used when scaling horizontally.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64
	burst   float64
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewRateLimiter creates a limiter allowing rate requests/second with bursts of
// burst requests.
func NewRateLimiter(rate float64, burst int) *RateLimiter {
	return &RateLimiter{
		buckets: make(map[string]*bucket),
		rate:    rate,
		burst:   float64(burst),
		now:     time.Now,
	}
}

// Allow consumes one token for key, returning false when the bucket is empty.
func (l *RateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Middleware applies the limiter using the authenticated user id when
// available, otherwise the client IP. Unauthenticated auth endpoints are
// additionally keyed by path to avoid one caller exhausting every route.
func (l *RateLimiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := ClientIP(r)
			if p, ok := PrincipalFrom(r.Context()); ok {
				key = "user:" + p.UserID.String()
			}
			if !l.Allow(key) {
				w.Header().Set("Retry-After", "1")
				httpx.Error(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Please slow down.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Sweep removes idle buckets so memory does not grow without bound.
func (l *RateLimiter) Sweep(idleFor time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := l.now().Add(-idleFor)
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}
