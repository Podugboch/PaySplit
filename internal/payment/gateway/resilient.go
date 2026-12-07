package gateway

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/resilience"
)

// Operation categories used for independent circuit breakers.
const (
	OpVirtualAccounts         = "virtual_accounts"
	OpVirtualAccountLookup    = "virtual_account_lookup"
	OpBankDirectory           = "bank_directory"
	OpAccountResolution       = "account_resolution"
	OpBeneficiaryRegistration = "beneficiary_registration"
	OpTransferInitiation      = "transfer_initiation"
	OpTransferVerification    = "transfer_verification"
	OpTransactionListing      = "transaction_listing"
	OpTransactionVerification = "transaction_verification"
	OpHealth                  = "health"
)

// ResilientConfig tunes the resilience decorator.
type ResilientConfig struct {
	BreakerFailureThreshold int
	BreakerSuccessThreshold int
	BreakerRecoveryPeriod   time.Duration
	BreakerHalfOpenMax      int
	RetryMaxAttempts        int
	RetryInitialDelay       time.Duration
	RetryMaxDelay           time.Duration
	RetryMaxTotal           time.Duration
	RetryBudget             float64
	JitterFraction          float64
	// BreakerStore optionally shares breaker state across instances
	// (PostgreSQL-backed in production wiring). Nil keeps local-only state.
	BreakerStore resilience.BreakerStore
}

// ResilientProvider decorates a Provider with circuit breakers, safe retries,
// health tracking and metrics. Read-only operations retry; financial writes
// are never retried blindly.
type ResilientProvider struct {
	inner    Provider
	breakers *resilience.Breakers
	metrics  *resilience.Metrics
	cfg      ResilientConfig
}

// NewResilientProvider wraps p. Transition logs go through onTransition.
func NewResilientProvider(p Provider, cfg ResilientConfig, metrics *resilience.Metrics,
	onTransition func(from, to resilience.BreakerState, reason string)) *ResilientProvider {
	breakerCfg := resilience.BreakerConfig{
		FailureThreshold: cfg.BreakerFailureThreshold,
		SuccessThreshold: cfg.BreakerSuccessThreshold,
		RecoveryPeriod:   cfg.BreakerRecoveryPeriod,
		HalfOpenMax:      cfg.BreakerHalfOpenMax,
		OnTransition: func(from, to resilience.BreakerState, reason string) {
			if metrics != nil {
				metrics.RecordBreakerTransition(from, to)
			}
			if onTransition != nil {
				onTransition(from, to, reason)
			}
		},
	}
	var breakers *resilience.Breakers
	if cfg.BreakerStore != nil {
		breakers = resilience.NewBreakersWithStore(breakerCfg, p.Name(), cfg.BreakerStore)
	} else {
		breakers = resilience.NewBreakers(breakerCfg)
	}
	return &ResilientProvider{inner: p, breakers: breakers, metrics: metrics, cfg: cfg}
}

// Breakers exposes the breaker group for administration.
func (r *ResilientProvider) Breakers() *resilience.Breakers { return r.breakers }

// Name implements Provider.
func (r *ResilientProvider) Name() string { return r.inner.Name() }

// Capabilities implements Provider.
func (r *ResilientProvider) Capabilities() Capabilities { return r.inner.Capabilities() }

// call runs a provider operation under a breaker. readOnly operations retry on
// safe (retryable) errors; writes run at most once.
func call[T any](r *ResilientProvider, ctx context.Context, op string, readOnly bool,
	fn func(context.Context) (T, error)) (T, error) {
	var zero T
	b := r.breakers.For(op)
	if !b.Allow() {
		if r.metrics != nil {
			r.metrics.RecordRequest(r.inner.Name(), op, 0, true)
		}
		return zero, &ProviderError{Provider: r.inner.Name(), Operation: op,
			Kind: ErrUnavailable, Message: "circuit breaker is open", PreSubmission: true}
	}
	start := time.Now()
	var out T
	var err error
	if readOnly {
		policy := resilience.RetryPolicy{
			MaxAttempts: r.cfg.RetryMaxAttempts,
			MaxDelay:    r.cfg.RetryMaxDelay,
			MaxTotal:    r.cfg.RetryMaxTotal,
			Backoff: resilience.Backoff{
				Initial: r.cfg.RetryInitialDelay, Max: r.cfg.RetryMaxDelay,
				Factor: 2, JitterFraction: r.cfg.JitterFraction,
			},
			Budget:   resilience.NewBudget(r.cfg.RetryBudget, 1),
			Classify: classifyRetry,
			Metrics:  r.metrics, Operation: op,
		}
		err = policy.Do(ctx, func(ctx context.Context) error {
			var callErr error
			out, callErr = fn(ctx)
			return callErr
		})
	} else {
		out, err = fn(ctx)
	}
	b.Record(!countsAsProviderFailure(err))
	if r.metrics != nil {
		r.metrics.RecordRequest(r.inner.Name(), op, time.Since(start), err != nil)
	}
	return out, err
}

// classifyRetry retries only transient provider failures and honors Retry-After.
func classifyRetry(err error) (bool, time.Duration) {
	pe, ok := AsProviderError(err)
	if !ok {
		return false, 0 // unclassified: do not retry
	}
	if !pe.Retryable() {
		return false, 0
	}
	return true, pe.RetryAfter
}

// BreakerState returns the current state of one operation's circuit breaker
// without consuming a probe slot. Routing uses it for pre-submission
// eligibility checks. Unknown operations report closed only if never used;
// callers should treat the returned value as an observation, not a permit.
func (r *ResilientProvider) BreakerState(op string) resilience.BreakerState {
	return r.breakers.For(op).State()
}

// BreakerStatus returns a snapshot of one operation's circuit breaker.
func (r *ResilientProvider) BreakerStatus(op string) resilience.BreakerStatus {
	return r.breakers.For(op).Status()
}

// countsAsProviderFailure counts only availability failures, never business
// rejections or customer validation errors.
func countsAsProviderFailure(err error) bool {
	if err == nil {
		return false
	}
	pe, ok := AsProviderError(err)
	if !ok {
		return true // transport-level unknown failure
	}
	if pe.PreSubmissionRejection() {
		return false // local refusal; the breaker is already open
	}
	switch pe.Kind {
	case ErrUnavailable, ErrAmbiguous, ErrTimeout, ErrRateLimited:
		return true
	default:
		return false
	}
}

// AuthorizationSatisfied forwards the optional authorization signal from
// the wrapped provider (e.g. Monnify MFA). Providers without the signal
// are treated as satisfied (no unattended-authorization gate modeled).
func (r *ResilientProvider) AuthorizationSatisfied() bool {
	if p, ok := r.inner.(interface{ AuthorizationSatisfied() bool }); ok {
		return p.AuthorizationSatisfied()
	}
	return true
}

// IdentityRequired forwards the optional identity-requirement signal from
// the wrapped provider (e.g. Monnify reserved accounts require a BVN/NIN),
// so callers gating on it work through the resilient decorator too.
func (r *ResilientProvider) IdentityRequired() bool {
	if p, ok := r.inner.(interface{ IdentityRequired() bool }); ok {
		return p.IdentityRequired()
	}
	return false
}

// ProvisionVirtualAccount implements VirtualAccountProvisioner (write, no retry).
func (r *ResilientProvider) ProvisionVirtualAccount(ctx context.Context, req VirtualAccountRequest) (*VirtualAccount, error) {
	p := r.inner.(VirtualAccountProvisioner)
	return call(r, ctx, OpVirtualAccounts, false, func(ctx context.Context) (*VirtualAccount, error) {
		return p.ProvisionVirtualAccount(ctx, req)
	})
}

// GetVirtualAccount implements VirtualAccountVerifier (read, retried).
func (r *ResilientProvider) GetVirtualAccount(ctx context.Context, customerCode string) (*VirtualAccount, error) {
	p := r.inner.(VirtualAccountVerifier)
	return call(r, ctx, OpVirtualAccountLookup, true, func(ctx context.Context) (*VirtualAccount, error) {
		return p.GetVirtualAccount(ctx, customerCode)
	})
}

// ListBanks implements BankDirectory (read, retried).
func (r *ResilientProvider) ListBanks(ctx context.Context) ([]Bank, error) {
	p := r.inner.(BankDirectory)
	return call(r, ctx, OpBankDirectory, true, func(ctx context.Context) ([]Bank, error) {
		return p.ListBanks(ctx)
	})
}

// ResolveAccount implements BankDirectory (read-only, retried).
func (r *ResilientProvider) ResolveAccount(ctx context.Context, accountNumber, bankCode string) (*ResolvedAccount, error) {
	p := r.inner.(BankDirectory)
	return call(r, ctx, OpAccountResolution, true, func(ctx context.Context) (*ResolvedAccount, error) {
		return p.ResolveAccount(ctx, accountNumber, bankCode)
	})
}

// RegisterBeneficiary implements BeneficiaryRegistrar (write, no retry).
func (r *ResilientProvider) RegisterBeneficiary(ctx context.Context, req BeneficiaryRequest) (*BeneficiaryRegistration, error) {
	p := r.inner.(BeneficiaryRegistrar)
	return call(r, ctx, OpBeneficiaryRegistration, false, func(ctx context.Context) (*BeneficiaryRegistration, error) {
		return p.RegisterBeneficiary(ctx, req)
	})
}

// InitiateTransfer implements TransferService (financial write, never retried).
func (r *ResilientProvider) InitiateTransfer(ctx context.Context, req TransferRequest) (*TransferResult, error) {
	p := r.inner.(TransferService)
	return call(r, ctx, OpTransferInitiation, false, func(ctx context.Context) (*TransferResult, error) {
		return p.InitiateTransfer(ctx, req)
	})
}

// VerifyTransfer implements TransferService (read, retried).
func (r *ResilientProvider) VerifyTransfer(ctx context.Context, reference string) (*TransferResult, error) {
	p := r.inner.(TransferService)
	return call(r, ctx, OpTransferVerification, true, func(ctx context.Context) (*TransferResult, error) {
		return p.VerifyTransfer(ctx, reference)
	})
}

// ListTransactions implements TransactionService (read, retried).
func (r *ResilientProvider) ListTransactions(ctx context.Context, q TransactionQuery) ([]DepositRecord, error) {
	p := r.inner.(TransactionService)
	return call(r, ctx, OpTransactionListing, true, func(ctx context.Context) ([]DepositRecord, error) {
		return p.ListTransactions(ctx, q)
	})
}

// VerifyTransaction implements TransactionService (read, retried).
func (r *ResilientProvider) VerifyTransaction(ctx context.Context, reference string) (*DepositRecord, error) {
	p := r.inner.(TransactionService)
	return call(r, ctx, OpTransactionVerification, true, func(ctx context.Context) (*DepositRecord, error) {
		return p.VerifyTransaction(ctx, reference)
	})
}

// VerifyWebhook implements WebhookVerifier. It is deliberately NOT gated by a
// circuit breaker: webhook ingestion must stay durable during provider
// downtime.
func (r *ResilientProvider) VerifyWebhook(body []byte, headers http.Header) bool {
	return r.inner.(WebhookVerifier).VerifyWebhook(body, headers)
}

// NormalizeWebhook implements WebhookNormalizer (local, no breaker).
func (r *ResilientProvider) NormalizeWebhook(body []byte) (*NormalizedEvent, error) {
	return r.inner.(WebhookNormalizer).NormalizeWebhook(body)
}

// CheckHealth implements HealthChecker without a breaker (a probe must still
// work while the circuit is open so recovery can be observed).
func (r *ResilientProvider) CheckHealth(ctx context.Context) error {
	return r.inner.(HealthChecker).CheckHealth(ctx)
}

var (
	_ Provider                  = (*ResilientProvider)(nil)
	_ VirtualAccountProvisioner = (*ResilientProvider)(nil)
	_ VirtualAccountVerifier    = (*ResilientProvider)(nil)
	_ BankDirectory             = (*ResilientProvider)(nil)
	_ BeneficiaryRegistrar      = (*ResilientProvider)(nil)
	_ TransferService           = (*ResilientProvider)(nil)
	_ TransactionService        = (*ResilientProvider)(nil)
	_ WebhookVerifier           = (*ResilientProvider)(nil)
	_ WebhookNormalizer         = (*ResilientProvider)(nil)
	_ HealthChecker             = (*ResilientProvider)(nil)
)

var _ = errors.Is
