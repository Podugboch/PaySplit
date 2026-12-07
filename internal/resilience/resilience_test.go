package resilience

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_700_000_000, 0)} }

func TestBreakerOpensOnThreshold(t *testing.T) {
	clk := newFakeClock()
	var transitions []BreakerState
	b := NewBreaker(BreakerConfig{FailureThreshold: 3, SuccessThreshold: 1, RecoveryPeriod: time.Minute,
		Now: clk.Now, OnTransition: func(_, to BreakerState, _ string) { transitions = append(transitions, to) }})
	for i := 0; i < 2; i++ {
		if !b.Allow() {
			t.Fatal("closed breaker must allow")
		}
		b.Record(false)
	}
	if b.State() != StateClosed {
		t.Fatalf("opened below threshold: %s", b.State())
	}
	b.Record(false)
	if b.State() != StateOpen {
		t.Fatalf("state = %s, want open", b.State())
	}
	if b.Allow() {
		t.Fatal("open breaker allowed a call")
	}
	if len(transitions) == 0 || transitions[len(transitions)-1] != StateOpen {
		t.Fatalf("no open transition logged: %v", transitions)
	}
}

func TestBreakerHalfOpenRecoveryAndFailedProbe(t *testing.T) {
	clk := newFakeClock()
	b := NewBreaker(BreakerConfig{FailureThreshold: 1, SuccessThreshold: 2, RecoveryPeriod: time.Minute,
		HalfOpenMax: 1, Now: clk.Now})
	b.Record(false)
	if b.State() != StateOpen {
		t.Fatalf("state = %s", b.State())
	}
	clk.Advance(time.Minute)
	if b.State() != StateHalfOpen {
		t.Fatalf("state = %s, want half_open", b.State())
	}
	// Limited half-open probes.
	if !b.Allow() {
		t.Fatal("first probe rejected")
	}
	if b.Allow() {
		t.Fatal("second concurrent probe allowed beyond limit")
	}
	b.Record(false)
	if b.State() != StateOpen {
		t.Fatalf("failed probe did not reopen: %s", b.State())
	}
	clk.Advance(time.Minute)
	if !b.Allow() {
		t.Fatal("probe rejected after recovery")
	}
	b.Record(true)
	if b.State() != StateHalfOpen {
		t.Fatalf("closed before success threshold: %s", b.State())
	}
	if !b.Allow() {
		t.Fatal("second probe rejected")
	}
	b.Record(true)
	if b.State() != StateClosed {
		t.Fatalf("state = %s, want closed", b.State())
	}
}

func TestBreakerConcurrentAccess(t *testing.T) {
	b := NewBreaker(BreakerConfig{FailureThreshold: 3, RecoveryPeriod: time.Millisecond})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if b.Allow() {
				b.Record(i%3 != 0)
			}
			_ = b.Status()
		}(i)
	}
	wg.Wait()
	_ = b.State()
}

func TestBackoffExponentialAndJitter(t *testing.T) {
	b := Backoff{Initial: time.Second, Max: 10 * time.Second, Factor: 2}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second}
	for i, w := range want {
		if got := b.Duration(i); got != w {
			t.Fatalf("attempt %d = %s, want %s", i, got, w)
		}
	}
	j := Backoff{Initial: time.Second, Max: 10 * time.Second, Factor: 2, JitterFraction: 0.2,
		Rand: func() float64 { return 0 }}
	if got := j.Duration(1); got != 1600*time.Millisecond {
		t.Fatalf("jittered = %s, want 1.6s", got)
	}
	if got := j.Duration(0); got != 800*time.Millisecond {
		t.Fatalf("jittered = %s, want 0.8s", got)
	}
}

func TestRetryPolicyRetriesReadOnlyAndHonorsRetryAfter(t *testing.T) {
	var delays []time.Duration
	attempts := 0
	p := RetryPolicy{
		MaxAttempts: 3, Backoff: Backoff{Initial: time.Millisecond, Max: time.Second},
		Classify: func(err error) (bool, time.Duration) { return true, 2 * time.Second },
		Sleep:    func(_ context.Context, d time.Duration) error { delays = append(delays, d); return nil },
		Budget:   NewBudget(5, 1),
	}
	err := p.Do(context.Background(), func(context.Context) error {
		attempts++
		if attempts < 3 {
			return errors.New("transient")
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("err=%v attempts=%d", err, attempts)
	}
	if len(delays) != 2 || delays[0] != 2*time.Second {
		t.Fatalf("Retry-After not honored: %v", delays)
	}
}

func TestRetryBudgetExhaustion(t *testing.T) {
	b := NewBudget(2, 0.0001)
	var attempts int
	p := RetryPolicy{MaxAttempts: 10, Budget: b, Backoff: Backoff{Initial: time.Millisecond},
		Classify: func(error) (bool, time.Duration) { return true, 0 },
		Sleep:    func(context.Context, time.Duration) error { return nil }}
	err := p.Do(context.Background(), func(context.Context) error {
		attempts++
		return errors.New("provider down")
	})
	if !errors.Is(err, ErrRetryBudgetExhausted) {
		t.Fatalf("err = %v, want budget exhausted", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3 (1 + 2 budget tokens)", attempts)
	}
}

func TestRetryPolicyStopsOnNonRetryableAndContext(t *testing.T) {
	var attempts int
	p := RetryPolicy{MaxAttempts: 5, Classify: func(error) (bool, time.Duration) { return false, 0 }}
	terminal := errors.New("terminal")
	if err := p.Do(context.Background(), func(context.Context) error { attempts++; return terminal }); !errors.Is(err, terminal) || attempts != 1 {
		t.Fatalf("err=%v attempts=%d", err, attempts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p = RetryPolicy{MaxAttempts: 5, Classify: func(error) (bool, time.Duration) { return true, 0 },
		Sleep: Sleep}
	if err := p.Do(ctx, func(context.Context) error { attempts++; return errors.New("x") }); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestHealthMonitorDegradesAndRecovers(t *testing.T) {
	m := NewHealthMonitor(time.Minute, time.Second)
	ctx := context.Background()
	if h := m.Check(ctx, "p", func(context.Context) error { return errors.New("boom") }); h.Status != HealthDegraded {
		t.Fatalf("first failure = %s", h.Status)
	}
	m.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if h := m.Check(ctx, "p", func(context.Context) error { return errors.New("boom") }); h.Status != HealthUnavailable {
		t.Fatalf("second failure = %s", h.Status)
	}
	m.now = func() time.Time { return time.Now().Add(4 * time.Minute) }
	if h := m.Check(ctx, "p", func(context.Context) error { return nil }); h.Status != HealthHealthy {
		t.Fatalf("recovery = %s", h.Status)
	}
	// Cached result avoids another external probe.
	calls := 0
	m.Check(ctx, "p", func(context.Context) error { calls++; return nil })
	if calls != 0 {
		t.Fatal("fresh cache did not prevent a probe")
	}
}
