package resilience

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"time"
)

// Backoff produces exponential delays with optional jitter.
type Backoff struct {
	Initial time.Duration
	Max     time.Duration
	Factor  float64
	// JitterFraction randomizes the delay by up to this fraction (0..1).
	JitterFraction float64
	// Rand is injectable for deterministic tests; it returns [0,1).
	Rand func() float64
}

// cryptoFloat64 returns a crypto/rand float in [0,1) (jitter source).
func cryptoFloat64() float64 {
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return 0
	}
	return float64(binary.LittleEndian.Uint64(b[:])%1000000) / 1000000.0
}

// Duration returns the delay for a zero-based attempt.
func (b Backoff) Duration(attempt int) time.Duration {
	initial := b.Initial
	if initial <= 0 {
		initial = 500 * time.Millisecond
	}
	factor := b.Factor
	if factor < 1 {
		factor = 2
	}
	max := b.Max
	if max <= 0 {
		max = 30 * time.Second
	}
	d := initial
	for i := 0; i < attempt && d < max; i++ {
		d = time.Duration(float64(d) * factor)
	}
	if d > max {
		d = max
	}
	if b.JitterFraction > 0 {
		r := b.Rand
		if r == nil {
			r = cryptoFloat64
		}
		// Full-ish jitter around the computed delay: [d*(1-j), d].
		j := b.JitterFraction
		if j > 1 {
			j = 1
		}
		d = time.Duration(float64(d) * (1 - j + j*r()))
	}
	if d < 0 {
		return 0
	}
	return d
}

// Sleep waits for d or until ctx is done.
func Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ParseRetryAfter interprets a Retry-After value (seconds or HTTP date) into a
// delay, returning zero when absent or invalid.
func ParseRetryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if secs, err := time.ParseDuration(value + "s"); err == nil && secs > 0 {
		return secs
	}
	if t, err := time.Parse(time.RFC1123, value); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}
