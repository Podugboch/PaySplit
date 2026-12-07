package resilience

import (
	"context"
	"sync"
	"time"
)

// HealthStatus is a provider health state.
type HealthStatus string

// Provider health states.
const (
	HealthHealthy     HealthStatus = "healthy"
	HealthDegraded    HealthStatus = "degraded"
	HealthUnavailable HealthStatus = "unavailable"
	HealthUnknown     HealthStatus = "unknown"
)

// ProviderHealth is a cached health snapshot.
type ProviderHealth struct {
	Status              HealthStatus      `json:"status"`
	LastSuccess         *time.Time        `json:"last_success,omitempty"`
	LastFailure         *time.Time        `json:"last_failure,omitempty"`
	ConsecutiveFailures int               `json:"consecutive_failures"`
	Latency             time.Duration     `json:"latency_ns"`
	LatencyHuman        string            `json:"latency"`
	LastError           string            `json:"last_error,omitempty"`
	Capabilities        map[string]string `json:"capabilities,omitempty"`
	CheckedAt           *time.Time        `json:"checked_at,omitempty"`
}

// Probe performs a documented, non-mutating provider check.
type Probe func(ctx context.Context) error

// HealthMonitor caches health probes per provider to avoid excess requests.
type HealthMonitor struct {
	mu        sync.Mutex
	cacheTTL  time.Duration
	timeout   time.Duration
	now       func() time.Time
	providers map[string]*ProviderHealth
}

// NewHealthMonitor builds a monitor. cacheTTL bounds external probe frequency.
func NewHealthMonitor(cacheTTL, timeout time.Duration) *HealthMonitor {
	if cacheTTL <= 0 {
		cacheTTL = 60 * time.Second
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &HealthMonitor{cacheTTL: cacheTTL, timeout: timeout, now: time.Now,
		providers: make(map[string]*ProviderHealth)}
}

// Check probes a provider, returning the cached result when fresh.
func (m *HealthMonitor) Check(ctx context.Context, name string, probe Probe) ProviderHealth {
	m.mu.Lock()
	h, ok := m.providers[name]
	if ok && h.CheckedAt != nil && m.now().Sub(*h.CheckedAt) < m.cacheTTL {
		snap := *h
		m.mu.Unlock()
		return snap
	}
	if !ok {
		h = &ProviderHealth{Status: HealthUnknown, Capabilities: map[string]string{}}
		m.providers[name] = h
	}
	m.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	start := time.Now()
	var err error
	if probe != nil {
		err = probe(probeCtx)
	}
	latency := time.Since(start)

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	h.CheckedAt = &now
	h.Latency = latency
	h.LatencyHuman = latency.String()
	if err != nil {
		h.ConsecutiveFailures++
		h.LastFailure = &now
		h.LastError = err.Error()
		if h.ConsecutiveFailures <= 1 {
			h.Status = HealthDegraded
		} else {
			h.Status = HealthUnavailable
		}
	} else {
		h.ConsecutiveFailures = 0
		h.LastSuccess = &now
		h.LastError = ""
		h.Status = HealthHealthy
	}
	return *h
}

// SetCapability records capability-specific availability. A healthy provider
// probe is not proof that every capability works.
func (m *HealthMonitor) SetCapability(provider, capability string, available bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.providers[provider]
	if !ok {
		h = &ProviderHealth{Status: HealthUnknown, Capabilities: map[string]string{}}
		m.providers[provider] = h
	}
	if h.Capabilities == nil {
		h.Capabilities = map[string]string{}
	}
	if available {
		h.Capabilities[capability] = "available"
	} else {
		h.Capabilities[capability] = "unavailable"
	}
}

// Invalidate drops a cached entry so the next Check probes again.
func (m *HealthMonitor) Invalidate(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.providers, name)
}

// Snapshot returns all cached provider health.
func (m *HealthMonitor) Snapshot() map[string]ProviderHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]ProviderHealth, len(m.providers))
	for k, v := range m.providers {
		out[k] = *v
	}
	return out
}

// Get returns one provider's cached health.
func (m *HealthMonitor) Get(name string) ProviderHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.providers[name]; ok {
		return *h
	}
	return ProviderHealth{Status: HealthUnknown}
}
