package resilience

import (
	"sync"
	"time"
)

// Metrics is a small, dependency-free collector for operational counters.
// It intentionally stores no customer or financial payload data.
type Metrics struct {
	mu                 sync.Mutex
	requests           map[string]int64
	successes          map[string]int64
	failures           map[string]int64
	latencySum         map[string]time.Duration
	latencyCount       map[string]int64
	retries            int64
	budgetExhausted    int64
	breakerTransitions int64
	unknownOutcomes    int64
	pendingRecon       int64
	unresolvedDisc     int64
}

// NewMetrics returns an empty collector.
func NewMetrics() *Metrics {
	return &Metrics{
		requests: map[string]int64{}, successes: map[string]int64{}, failures: map[string]int64{},
		latencySum: map[string]time.Duration{}, latencyCount: map[string]int64{},
	}
}

// RecordRequest counts a provider call with its latency and outcome. The key
// is "provider.operation"; no request or response data is stored.
func (m *Metrics) RecordRequest(provider, operation string, latency time.Duration, failed bool) {
	if m == nil {
		return
	}
	k := provider + "." + operation
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[k]++
	if failed {
		m.failures[k]++
	} else {
		m.successes[k]++
	}
	m.latencySum[k] += latency
	m.latencyCount[k]++
}

// RecordRetry counts a retry attempt.
func (m *Metrics) RecordRetry(operation string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.retries++
	m.mu.Unlock()
}

// RecordBudgetExhausted counts a denied retry.
func (m *Metrics) RecordBudgetExhausted(operation string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.budgetExhausted++
	m.mu.Unlock()
}

// RecordBreakerTransition counts a state change.
func (m *Metrics) RecordBreakerTransition(from, to BreakerState) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.breakerTransitions++
	m.mu.Unlock()
}

// RecordUnknownOutcome counts a payment whose provider outcome is unknown.
func (m *Metrics) RecordUnknownOutcome() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.unknownOutcomes++
	m.mu.Unlock()
}

// SetPendingReconciliation records the current backlog gauge.
func (m *Metrics) SetPendingReconciliation(n int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.pendingRecon = n
	m.mu.Unlock()
}

// SetUnresolvedDiscrepancies records the current open discrepancy gauge.
func (m *Metrics) SetUnresolvedDiscrepancies(n int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.unresolvedDisc = n
	m.mu.Unlock()
}

// Snapshot returns a JSON-friendly copy.
func (m *Metrics) Snapshot() map[string]any {
	if m == nil {
		return map[string]any{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	latency := make(map[string]string, len(m.latencySum))
	for k := range m.latencySum {
		if m.latencyCount[k] > 0 {
			latency[k] = (m.latencySum[k] / time.Duration(m.latencyCount[k])).String()
		}
	}
	cp := func(in map[string]int64) map[string]int64 {
		out := make(map[string]int64, len(in))
		for k, v := range in {
			out[k] = v
		}
		return out
	}
	return map[string]any{
		"provider_requests": cp(m.requests), "provider_successes": cp(m.successes),
		"provider_failures": cp(m.failures), "provider_avg_latency": latency,
		"retry_attempts": m.retries, "retry_budget_exhausted": m.budgetExhausted,
		"circuit_breaker_transitions": m.breakerTransitions,
		"unknown_payment_outcomes":    m.unknownOutcomes,
		"pending_reconciliation":      m.pendingRecon,
		"unresolved_discrepancies":    m.unresolvedDisc,
	}
}
