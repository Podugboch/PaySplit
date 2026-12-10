package middleware

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DBRateLimiter is a PostgreSQL-backed fixed-window rate limiter shared
// across API instances (Phase 7). Counters live in rate_limit_buckets and
// are incremented atomically (single upsert), so the limit holds globally
// regardless of which instance serves the request. On store failure it
// fails CLOSED (503) for the endpoints it protects (auth/sensitive routes):
// silently allowing unlimited auth attempts during a DB outage would be
// worse than rejecting, and the DB outage breaks those endpoints anyway.
type DBRateLimiter struct {
	pool    *pgxpool.Pool
	burst   int64
	window  time.Duration
	now     func() time.Time
	proxies []*net.IPNet
}

// NewDBRateLimiterWithProxies is NewDBRateLimiter with trusted-proxy
// CIDRs for X-Forwarded-For handling (empty/nil preserves RemoteAddr-only).
func NewDBRateLimiterWithProxies(pool *pgxpool.Pool, rate float64, burst int, proxies []*net.IPNet) *DBRateLimiter {
	l := NewDBRateLimiter(pool, rate, burst)
	l.proxies = proxies
	return l
}

// NewDBRateLimiterWithClock is NewDBRateLimiter with an injectable clock
// (used by tests to make window boundaries deterministic; production
// wiring uses NewDBRateLimiter with the real clock).
func NewDBRateLimiterWithClock(pool *pgxpool.Pool, rate float64, burst int, now func() time.Time) *DBRateLimiter {
	l := NewDBRateLimiter(pool, rate, burst)
	if now != nil {
		l.now = now
	}
	return l
}

// NewDBRateLimiter builds a limiter approximating rate/sec with bursts of
// burst: the fixed window is burst/rate seconds (clamped to [1s, 60s]).
func NewDBRateLimiter(pool *pgxpool.Pool, rate float64, burst int) *DBRateLimiter {
	window := time.Second
	if rate > 0 && burst > 0 {
		window = time.Duration(float64(burst) / rate * float64(time.Second))
	}
	if window < time.Second {
		window = time.Second
	}
	if window > time.Minute {
		window = time.Minute
	}
	return &DBRateLimiter{pool: pool, burst: int64(burst), window: window, now: time.Now}
}

// Allow consumes one token for key in the current window.
func (l *DBRateLimiter) Allow(ctx context.Context, key string) (bool, error) {
	now := l.now().UTC()
	windowStart := now.Truncate(l.window)
	var count int64
	err := l.pool.QueryRow(ctx, `INSERT INTO rate_limit_buckets (key, window_start, count)
		VALUES ($1, $2, 1)
		ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limit_buckets.count + 1
		RETURNING count`, key, windowStart).Scan(&count)
	if err != nil {
		return false, err
	}
	// Opportunistic cleanup of this key's expired windows (best effort).
	_, _ = l.pool.Exec(ctx, `DELETE FROM rate_limit_buckets WHERE key = $1 AND window_start < $2`,
		key, windowStart.Add(-l.window))
	return count <= l.burst, nil
}

// PurgeExpired removes buckets whose window has fully elapsed (Phase 20
// §M): only rows with window_start + window <= now are deleted, in bounded
// batches, so active windows and live abuse counters can never be reset by
// cleanup and lock contention stays bounded. Returns rows deleted.
// Best-effort: callers log and continue on error (admission already cleans
// the accessed key opportunistically).
func (l *DBRateLimiter) PurgeExpired(ctx context.Context, batchLimit int) (int64, error) {
	if batchLimit <= 0 {
		batchLimit = 1000
	}
	cutoff := l.now().UTC().Add(-l.window)
	var total int64
	for batch := 0; batch < 20; batch++ {
		tag, err := l.pool.Exec(ctx, `DELETE FROM rate_limit_buckets WHERE ctid IN (
			SELECT ctid FROM rate_limit_buckets WHERE window_start <= $1 LIMIT $2)`, cutoff, batchLimit)
		if err != nil {
			return total, err
		}
		n := tag.RowsAffected()
		total += n
		if n < int64(batchLimit) {
			break
		}
	}
	return total, nil
}

// Middleware applies the distributed limiter using the authenticated user
// id when available, otherwise the client IP (same keying as the in-memory
// limiter).
func (l *DBRateLimiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := ClientIPTrusted(r, l.proxies)
			if p, ok := PrincipalFrom(r.Context()); ok {
				key = "user:" + p.UserID.String()
			}
			allowed, err := l.Allow(r.Context(), key)
			if err != nil {
				httpx.Error(w, http.StatusServiceUnavailable, "rate_limiter_unavailable", "Rate limiting is temporarily unavailable.")
				return
			}
			if !allowed {
				w.Header().Set("Retry-After", "1")
				httpx.Error(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Please slow down.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
