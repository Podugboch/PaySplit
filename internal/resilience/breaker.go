// Package resilience provides reusable reliability primitives: circuit
// breakers, exponential backoff with jitter, retry budgets and policies,
// provider health tracking and lightweight operational metrics.
package resilience

import (
	"context"
	"errors"
	"sync"
	"time"
)

// BreakerState is a circuit breaker state.
type BreakerState string

// Circuit breaker states.
const (
	StateClosed   BreakerState = "closed"
	StateOpen     BreakerState = "open"
	StateHalfOpen BreakerState = "half_open"
)

// ErrCircuitOpen is returned when the breaker rejects a call.
var ErrCircuitOpen = errors.New("resilience: circuit breaker is open")

// BreakerConfig configures one breaker.
type BreakerConfig struct {
	// FailureThreshold is the number of consecutive counted failures that
	// opens the circuit.
	FailureThreshold int
	// SuccessThreshold is the number of consecutive half-open successes that
	// closes the circuit again.
	SuccessThreshold int
	// RecoveryPeriod is how long the circuit stays open before probing.
	RecoveryPeriod time.Duration
	// HalfOpenMax limits concurrent probe requests.
	HalfOpenMax int
	// Now is injectable for deterministic tests.
	Now func() time.Time
	// OnTransition receives every state change for structured logging.
	OnTransition func(from, to BreakerState, reason string)
}

func (c BreakerConfig) withDefaults() BreakerConfig {
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = 5
	}
	if c.SuccessThreshold <= 0 {
		c.SuccessThreshold = 2
	}
	if c.RecoveryPeriod <= 0 {
		c.RecoveryPeriod = 30 * time.Second
	}
	if c.HalfOpenMax <= 0 {
		c.HalfOpenMax = 1
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// Breaker is a concurrency-safe circuit breaker. When a shared store is
// attached (Phase 7), state is coordinated across application instances
// through PostgreSQL; store errors fall back to the local in-memory logic
// so a coordination outage never wedges provider calls.
type Breaker struct {
	mu                sync.Mutex
	cfg               BreakerConfig
	state             BreakerState
	failures          int
	halfOpenSuccesses int
	halfOpenInFlight  int
	openedAt          time.Time
	probeSeq          int64
	store             BreakerStore
	storeProvider     string
	storeOp           string
}

// NewBreaker builds a closed breaker.
func NewBreaker(cfg BreakerConfig) *Breaker {
	return &Breaker{cfg: cfg.withDefaults(), state: StateClosed}
}

// State returns the current state, transitioning open -> half-open when the
// recovery period elapsed.
func (b *Breaker) State() BreakerState {
	if b.store != nil {
		if snap, found, err := b.loadStore(); err == nil && found {
			b.mu.Lock()
			b.mirror(snap)
			st := b.state
			b.mu.Unlock()
			if st == StateOpen && snap.OpenedUntil != nil && !b.cfg.Now().Before(*snap.OpenedUntil) {
				return StateHalfOpen
			}
			return st
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maybeHalfOpen()
	return b.state
}

func (b *Breaker) storeCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Second)
}

func (b *Breaker) loadStore() (BreakerSnapshot, bool, error) {
	ctx, cancel := b.storeCtx()
	defer cancel()
	return b.store.Load(ctx, b.storeProvider, b.storeOp)
}

// mirror copies a store snapshot into local fields (caller holds mu).
func (b *Breaker) mirror(snap BreakerSnapshot) {
	b.state = snap.State
	b.failures = snap.Failures
	b.halfOpenSuccesses = snap.Successes
	if snap.OpenedUntil != nil {
		b.openedAt = snap.OpenedUntil.Add(-b.cfg.RecoveryPeriod)
	}
}

func (b *Breaker) allowStore() (bool, bool) {
	ctx, cancel := b.storeCtx()
	defer cancel()
	snap, found, err := b.store.Load(ctx, b.storeProvider, b.storeOp)
	if err != nil {
		return false, false
	}
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if !found {
		return true, true
	}
	b.mirror(snap)
	switch snap.State {
	case StateClosed:
		return true, true
	case StateOpen:
		if snap.OpenedUntil != nil && now.Before(*snap.OpenedUntil) {
			return false, true
		}
		claimed, cerr := b.store.TryHalfOpen(ctx, b.storeProvider, b.storeOp, now)
		if cerr != nil {
			return false, false
		}
		if claimed {
			b.transition(StateHalfOpen, "recovery period elapsed (shared)")
			b.halfOpenSuccesses = 0
			b.halfOpenInFlight = 1
			return true, true
		}
		return false, true
	case StateHalfOpen:
		claimed, cerr := b.store.ClaimProbe(ctx, b.storeProvider, b.storeOp, now)
		if cerr != nil {
			return false, false
		}
		if claimed {
			b.halfOpenInFlight = 1
			return true, true
		}
		return false, true
	}
	return true, true
}

func (b *Breaker) recordStore(success bool) bool {
	ctx, cancel := b.storeCtx()
	defer cancel()
	snap, found, err := b.store.Load(ctx, b.storeProvider, b.storeOp)
	if err != nil {
		return false
	}
	if !found {
		snap = BreakerSnapshot{State: StateClosed}
	}
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mirror(snap)
	if snap.State == StateHalfOpen {
		if b.halfOpenInFlight > 0 {
			b.halfOpenInFlight--
		}
		if success {
			after, aerr := b.store.AddSuccess(ctx, b.storeProvider, b.storeOp)
			if aerr != nil {
				return false
			}
			b.mirror(after)
			if after.Successes >= b.cfg.SuccessThreshold {
				if closed, cerr := b.store.TryClose(ctx, b.storeProvider, b.storeOp, b.cfg.SuccessThreshold); cerr == nil && closed {
					b.transition(StateClosed, "half-open probes succeeded (shared)")
					b.failures, b.halfOpenSuccesses = 0, 0
				}
			}
			return true
		}
		if opened, oerr := b.store.TryOpen(ctx, b.storeProvider, b.storeOp, now, b.cfg.RecoveryPeriod); oerr == nil && opened {
			b.transition(StateOpen, "half-open probe failed (shared)")
			b.openedAt = now
			b.halfOpenInFlight, b.halfOpenSuccesses = 0, 0
		}
		return true
	}
	if success {
		after, aerr := b.store.AddSuccess(ctx, b.storeProvider, b.storeOp)
		if aerr != nil {
			return false
		}
		b.mirror(after)
		return true
	}
	after, aerr := b.store.AddFailure(ctx, b.storeProvider, b.storeOp)
	if aerr != nil {
		return false
	}
	b.mirror(after)
	if after.Failures >= b.cfg.FailureThreshold {
		if opened, oerr := b.store.TryOpen(ctx, b.storeProvider, b.storeOp, now, b.cfg.RecoveryPeriod); oerr == nil && opened {
			b.transition(StateOpen, "failure threshold reached (shared)")
			b.openedAt = now
			b.halfOpenInFlight, b.halfOpenSuccesses = 0, 0
		}
	}
	return true
}

// Allow reports whether a call may proceed. In half-open state it reserves a
// probe slot that must be released with Record.
func (b *Breaker) Allow() bool {
	if b.store != nil {
		if ok, handled := b.allowStore(); handled {
			return ok
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maybeHalfOpen()
	switch b.state {
	case StateClosed:
		return true
	case StateHalfOpen:
		if b.halfOpenInFlight < b.cfg.HalfOpenMax {
			b.halfOpenInFlight++
			return true
		}
		return false
	default:
		return false
	}
}

// Record reports the outcome of an allowed call. Only provider-availability
// failures should be passed as failures; business rejections must be recorded
// as successes so they never open the circuit.
func (b *Breaker) Record(success bool) {
	if b.store != nil && b.recordStore(success) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case StateHalfOpen:
		if b.halfOpenInFlight > 0 {
			b.halfOpenInFlight--
		}
		if success {
			b.halfOpenSuccesses++
			if b.halfOpenSuccesses >= b.cfg.SuccessThreshold {
				b.transition(StateClosed, "half-open probes succeeded")
				b.failures, b.halfOpenSuccesses = 0, 0
			}
		} else {
			b.open("half-open probe failed")
		}
	case StateClosed:
		if success {
			b.failures = 0
			return
		}
		b.failures++
		if b.failures >= b.cfg.FailureThreshold {
			b.open("failure threshold reached")
		}
	}
}

// Reset closes the breaker (administrative recovery).
func (b *Breaker) Reset() {
	if b.store != nil {
		ctx, cancel := b.storeCtx()
		_ = b.store.Reset(ctx, b.storeProvider, b.storeOp)
		cancel()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.transition(StateClosed, "administrative reset")
	b.failures, b.halfOpenSuccesses, b.halfOpenInFlight = 0, 0, 0
}

func (b *Breaker) maybeHalfOpen() {
	if b.state == StateOpen && b.cfg.Now().Sub(b.openedAt) >= b.cfg.RecoveryPeriod {
		b.transition(StateHalfOpen, "recovery period elapsed")
		b.halfOpenSuccesses, b.halfOpenInFlight = 0, 0
	}
}

func (b *Breaker) open(reason string) {
	b.transition(StateOpen, reason)
	b.openedAt = b.cfg.Now()
	b.halfOpenInFlight, b.halfOpenSuccesses = 0, 0
}

func (b *Breaker) transition(to BreakerState, reason string) {
	if b.state == to {
		return
	}
	from := b.state
	b.state = to
	b.probeSeq++
	if b.cfg.OnTransition != nil {
		b.cfg.OnTransition(from, to, reason)
	}
}

// BreakerStatus is a snapshot for administration.
type BreakerStatus struct {
	State       BreakerState `json:"state"`
	Failures    int          `json:"failures"`
	OpenedAt    *time.Time   `json:"opened_at,omitempty"`
	RecoveryFor string       `json:"recovery_period"`
}

// Status returns a JSON-friendly snapshot.
func (b *Breaker) Status() BreakerStatus {
	if b.store != nil {
		if snap, found, err := b.loadStore(); err == nil && found {
			b.mu.Lock()
			b.mirror(snap)
			b.mu.Unlock()
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	st := BreakerStatus{State: b.state, Failures: b.failures, RecoveryFor: b.cfg.RecoveryPeriod.String()}
	if b.state != StateClosed && !b.openedAt.IsZero() {
		t := b.openedAt
		st.OpenedAt = &t
	}
	return st
}

// Breakers keeps independent breakers per operation category with
// concurrency-safe lazy creation.
type Breakers struct {
	mu       sync.Mutex
	cfg      BreakerConfig
	m        map[string]*Breaker
	store    BreakerStore
	provider string
}

// NewBreakers builds a breaker group with a shared configuration.
func NewBreakers(cfg BreakerConfig) *Breakers {
	return &Breakers{cfg: cfg, m: make(map[string]*Breaker)}
}

// NewBreakersWithStore builds a breaker group whose state is shared across
// instances through store (provider scopes the store rows).
func NewBreakersWithStore(cfg BreakerConfig, provider string, store BreakerStore) *Breakers {
	return &Breakers{cfg: cfg, m: make(map[string]*Breaker), store: store, provider: provider}
}

// For returns (creating if needed) the breaker for an operation category.
func (g *Breakers) For(name string) *Breaker {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.m[name]
	if !ok {
		b = NewBreaker(g.cfg)
		b.store = g.store
		b.storeProvider = g.provider
		b.storeOp = name
		g.m[name] = b
	}
	return b
}

// Snapshot returns every breaker's state.
func (g *Breakers) Snapshot() map[string]BreakerStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]BreakerStatus, len(g.m))
	for k, b := range g.m {
		out[k] = b.Status()
	}
	return out
}
