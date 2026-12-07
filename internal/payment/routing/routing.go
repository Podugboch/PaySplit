// Package routing implements provider-neutral, capability-aware payment
// routing and the safe automatic-failover policy (PaySplit V2 Phase 6).
//
// Safety model, in one paragraph: a routing decision is made and persisted
// BEFORE any network call; an intent that has already been submitted to a
// provider is owned by that provider forever and is never moved; automatic
// cross-provider failover is allowed ONLY after a proven pre-submission
// rejection (the provider was provably never contacted: local circuit
// refusal or pre-submission provider selection). Post-submission outcomes
// — including a provider-reported FAILED status or an authoritative HTTP
// rejection — NEVER authorize automatic cross-provider resubmission,
// because no provider guarantee in evidence establishes that such an
// outcome cannot subsequently execute; a failed status alone is not a
// failover licence. Terminal post-submission failures follow the
// single-provider path (attempt history kept, payout failed, funds
// released exactly once). Ambiguous outcomes (timeouts, lost responses,
// 5xx after submission, unrecognized provider codes/messages, processing,
// pending authorization, unknown status, contradictory evidence) never
// fail over and never release reserved funds; they stay attached to the
// original provider for verification. A health probe is connectivity
// evidence only, never proof that payouts work. Configuration flags alone
// do not make a provider eligible: a failover target additionally needs
// credentials, explicit enablement, capability+environment-scoped
// operational verification evidence, fresh verified funding, a compatible
// bank and an available circuit.
package routing

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// Beneficiary modes: how a provider expects transfer destinations.
const (
	ModeRecipientCode       = "recipient_code"
	ModeExplicitDestination = "explicit_destination"
	ModeEither              = "either"
)

// Health states (mirrors resilience.HealthStatus without an import cycle
// through gateway decisions; values are the same strings).
const (
	HealthHealthy     = "healthy"
	HealthDegraded    = "degraded"
	HealthUnavailable = "unavailable"
	HealthUnknown     = "unknown"
)

// Breaker states (mirrors resilience.BreakerState strings).
const (
	BreakerClosed   = "closed"
	BreakerOpen     = "open"
	BreakerHalfOpen = "half_open"
)

// Funding snapshot statuses.
const (
	FundingUnknown          = "unknown"
	FundingVerified         = "verified"
	FundingStale            = "stale"
	FundingInsufficient     = "insufficient"
	FundingSufficient       = "sufficient"
	FundingCurrencyMismatch = "currency_mismatch"
	FundingUnverifiedSource = "unverified_source"
)

// Eligibility reason codes (stable strings stored in the audit trail).
const (
	ReasonOK                      = "ok"
	ReasonNotRegistered           = "not_registered"
	ReasonNotConfigured           = "not_configured"
	ReasonProviderDisabled        = "provider_disabled"
	ReasonAdminDisabled           = "admin_disabled"
	ReasonTransferDisabled        = "transfer_disabled"
	ReasonUnverified              = "unverified"
	ReasonMissingCapability       = "missing_capability"
	ReasonHealthUnavailable       = "health_unavailable"
	ReasonHealthUnknown           = "health_unknown"
	ReasonCircuitOpen             = "circuit_open"
	ReasonUnsupportedCurrency     = "unsupported_currency"
	ReasonAmountOutOfRange        = "amount_out_of_range"
	ReasonUnsupportedBank         = "unsupported_bank"
	ReasonBankUnverified          = "bank_unverified"
	ReasonBeneficiaryIncompatible = "beneficiary_incompatible"
	ReasonAuthorizationRequired   = "authorization_required"
	ReasonFundingUnknown          = "funding_unknown"
	ReasonFundingStale            = "funding_stale"
	ReasonFundingInsufficient     = "funding_insufficient"
	ReasonFundingCurrencyMismatch = "funding_currency_mismatch"
	ReasonFundingUnverifiedSource = "funding_unverified_source"
	ReasonSandboxOnlyViolation    = "sandbox_only_violation"
)

// FundingSnapshot is an observed provider balance. ProviderVerified is
// true only when retrieved from the provider's documented balance API
// (Monnify GET /api/v2/disbursements/wallet-balance, Paystack GET
// /balance); operator-entered balances are Known but never
// ProviderVerified and can never alone authorize automatic failover.
// PaySplit never invents funding information.
type FundingSnapshot struct {
	Known            bool       `json:"known"`
	ProviderVerified bool       `json:"provider_verified"`
	AvailableKobo    int64      `json:"available_kobo,omitempty"`
	Currency         string     `json:"currency,omitempty"`
	FeeKobo          int64      `json:"fee_kobo,omitempty"`
	MinBufferKobo    int64      `json:"min_buffer_kobo,omitempty"`
	ReservedKobo     int64      `json:"reserved_kobo,omitempty"`
	VerifiedAt       *time.Time `json:"verified_at,omitempty"`
}

// Descriptor is everything the engine needs to know about one provider.
// It contains no secrets and no customer data.
type Descriptor struct {
	Name                   string               `json:"name"`
	Priority               int                  `json:"priority"`
	Registered             bool                 `json:"registered"`
	Configured             bool                 `json:"configured"`
	Enabled                bool                 `json:"enabled"`
	AdminDisabled          bool                 `json:"admin_disabled"`
	TransferEnabled        bool                 `json:"transfer_enabled"`
	Verified               bool                 `json:"verified"`
	IsSandbox              bool                 `json:"is_sandbox"`
	Capabilities           gateway.Capabilities `json:"capabilities,omitempty"`
	Health                 string               `json:"health"`
	BreakerState           string               `json:"breaker_state"`
	Funding                FundingSnapshot      `json:"funding"`
	Currencies             []string             `json:"currencies,omitempty"`
	MinAmountKobo          int64                `json:"min_amount_kobo,omitempty"`
	MaxAmountKobo          int64                `json:"max_amount_kobo,omitempty"`
	BankSupportKnown       bool                 `json:"bank_support_known"`
	SupportedBanks         []string             `json:"supported_banks,omitempty"`
	RequiresAuthorization  bool                 `json:"requires_authorization"`
	AuthorizationSatisfied bool                 `json:"authorization_satisfied"`
	BeneficiaryMode        string               `json:"beneficiary_mode"`
}

// AttemptOutcome describes the previous attempt on the same intent.
type AttemptOutcome struct {
	State          string `json:"state,omitempty"`
	ErrorKind      string `json:"error_kind,omitempty"`
	TransferStatus string `json:"transfer_status,omitempty"`
	RawStatus      string `json:"raw_status,omitempty"`
	PreSubmission  bool   `json:"pre_submission,omitempty"`
	Contradictory  bool   `json:"contradictory,omitempty"`
}

// Failure classifications stored on routing decisions.
const (
	FailurePreSubmissionRejected = "pre_submission_rejected"
	FailureTerminal              = "terminal_failure"
	FailureAmbiguous             = "ambiguous_outcome"
	FailureProcessing            = "processing"
	FailureAwaitingAuthorization = "awaiting_authorization"
	FailureSuccess               = "success"
	FailureReversed              = "reversed"
	FailureUnknown               = "unknown"
)

// ClassifyOutcome maps a previous attempt outcome to a failure class.
func ClassifyOutcome(o AttemptOutcome) string {
	if o.Contradictory {
		return FailureUnknown
	}
	raw := strings.ToUpper(o.RawStatus)
	if strings.Contains(raw, "AUTHORIZATION") || strings.Contains(raw, "OTP") || strings.Contains(raw, "MFA") {
		return FailureAwaitingAuthorization
	}
	if o.PreSubmission || o.State == "rejected_before_submission" {
		return FailurePreSubmissionRejected
	}
	switch o.TransferStatus {
	case string(gateway.TransferSuccess):
		return FailureSuccess
	case string(gateway.TransferFailed):
		return FailureTerminal
	case string(gateway.TransferReversed):
		return FailureReversed
	case string(gateway.TransferProcessing), string(gateway.TransferPending):
		return FailureProcessing
	}
	switch gateway.ErrorKind(o.ErrorKind) {
	case gateway.ErrInvalidRequest, gateway.ErrInsufficientFunding,
		gateway.ErrUnsupported, gateway.ErrAuthentication, gateway.ErrTerminal:
		// An authoritative HTTP rejection: the provider responded that the
		// transfer was not created. It cannot subsequently execute.
		return FailureTerminal
	case gateway.ErrAmbiguous, gateway.ErrTimeout, gateway.ErrUnavailable, gateway.ErrRateLimited:
		return FailureAmbiguous
	case gateway.ErrCircuitOpen:
		return FailurePreSubmissionRejected
	}
	switch o.State {
	case "succeeded":
		return FailureSuccess
	case "failed":
		return FailureTerminal
	case "reversed":
		return FailureReversed
	case "processing", "submitted":
		return FailureProcessing
	case "unknown":
		return FailureAmbiguous
	}
	return FailureUnknown
}

// FailoverAllowed reports whether AUTOMATIC cross-provider failover is
// financially safe after the given previous-attempt outcome, and why not
// otherwise. Only a proven pre-submission rejection (the provider was
// provably never contacted) may fail over. Every post-submission outcome
// is denied — including authoritatively reported terminal failures —
// because no provider guarantee in evidence establishes that a failed
// transfer cannot subsequently execute; resubmitting the same obligation
// to a second provider on that basis could execute it twice externally.
// Ambiguous, processing, authorization-pending, successful, reversed and
// contradictory outcomes are likewise always denied. Terminal failures
// still matter for audit classification (ClassifyOutcome) and for failing
// the payout through the single-provider path; they simply never trigger
// an automatic second-provider submission.
func FailoverAllowed(o AttemptOutcome) (bool, string) {
	if o.Contradictory {
		return false, "contradictory_financial_evidence"
	}
	switch ClassifyOutcome(o) {
	case FailurePreSubmissionRejected:
		return true, "pre_submission_rejection"
	case FailureTerminal:
		return false, "post_submission_terminal_no_automatic_failover"
	case FailureAwaitingAuthorization:
		return false, "awaiting_authorization"
	case FailureProcessing:
		return false, "transfer_processing"
	case FailureAmbiguous:
		return false, "ambiguous_outcome"
	case FailureSuccess:
		return false, "transfer_already_succeeded"
	case FailureReversed:
		return false, "transfer_reversed"
	default:
		return false, "unknown_outcome"
	}
}

// Request is one routing evaluation. It deliberately contains no account
// numbers, names or credentials: only the bank code and boolean beneficiary
// facts needed for compatibility checks.
type Request struct {
	IntentID             string
	Operation            gateway.Capability
	AmountKobo           int64
	Currency             string
	BankCode             string
	PrimaryProvider      string
	OriginalProvider     string
	ExistingProvider     string // provider that already owns a submitted attempt
	PreviousAttemptCount int
	PreviousOutcome      *AttemptOutcome
	// FailoverContext marks an automatic failover evaluation (a terminal
	// failure just occurred in this invocation, or an intent is being
	// resumed mid-failover). The original provider is excluded in this
	// context; manual retries evaluate with it allowed.
	FailoverContext        bool
	HasRecipientCode       bool
	RecipientProvider      string
	HasExplicitDestination bool
	VerifiedBankFor        map[string]bool
}

// Evaluation is one provider's eligibility verdict.
type Evaluation struct {
	Provider        string   `json:"provider"`
	Eligible        bool     `json:"eligible"`
	Reasons         []string `json:"reasons"`
	FundingDecision string   `json:"funding_decision"`
	Priority        int      `json:"priority"`
}

// Decision is the persisted result of one routing evaluation.
type Decision struct {
	IntentID              string       `json:"intent_id,omitempty"`
	OriginalProvider      string       `json:"original_provider,omitempty"`
	SelectedProvider      string       `json:"selected_provider,omitempty"`
	IsFailover            bool         `json:"is_failover"`
	Reason                string       `json:"reason"`
	FailureClassification string       `json:"failure_classification,omitempty"`
	PreviousAttemptState  string       `json:"previous_attempt_state,omitempty"`
	FundingDecision       string       `json:"funding_decision,omitempty"`
	Evaluations           []Evaluation `json:"evaluations,omitempty"`
	DecidedAt             time.Time    `json:"decided_at"`
}

// Config tunes the engine.
type Config struct {
	Enabled              bool
	PrimaryProvider      string
	SecondaryProvider    string
	SecondaryPriority    int
	MaxFailoverAttempts  int
	FundingFreshness     time.Duration
	DecisionTimeout      time.Duration
	RecoveryStablePeriod time.Duration
	RequireVerification  bool
	SandboxOnly          bool
}

// Engine is a concurrency-safe, capability-aware routing engine. It is
// pure with respect to the database: callers persist the returned Decision
// (see Repository) inside the same transaction that creates the attempt,
// before any external financial call.
type Engine struct {
	cfg Config
	now func() time.Time
	mu  sync.Mutex
	// Failback hysteresis state per provider name.
	healthySince map[string]time.Time
	wasSkipped   map[string]bool
	book         *FundingBook
}

// NewEngine builds an engine with safe defaults.
func NewEngine(cfg Config) *Engine {
	if cfg.PrimaryProvider == "" {
		cfg.PrimaryProvider = "paystack"
	}
	if cfg.SecondaryProvider == "" {
		cfg.SecondaryProvider = "monnify"
	}
	if cfg.MaxFailoverAttempts < 0 {
		cfg.MaxFailoverAttempts = 0
	}
	if cfg.FundingFreshness <= 0 {
		cfg.FundingFreshness = 10 * time.Minute
	}
	if cfg.DecisionTimeout <= 0 {
		cfg.DecisionTimeout = 5 * time.Second
	}
	// Verification is mandatory for failover targets. The zero value is
	// treated as enabled (safe default); application config validation
	// additionally rejects an explicit disable combined with failover.
	cfg.RequireVerification = true
	return &Engine{
		cfg: cfg, now: time.Now,
		healthySince: map[string]time.Time{},
		wasSkipped:   map[string]bool{},
	}
}

// WithNow injects a clock (tests).
func (e *Engine) WithNow(now func() time.Time) *Engine {
	if now != nil {
		e.now = now
	}
	return e
}

// WithFundingBook enables the in-memory funding book used by mock/test
// providers. Production persistence uses database reservations instead;
// the book never replaces them (see FundingBook docs).
func (e *Engine) WithFundingBook(b *FundingBook) *Engine {
	e.book = b
	return e
}

// Config returns the engine configuration.
func (e *Engine) Config() Config { return e.cfg }

// CheckFunding evaluates a funding snapshot for amount+fee+buffer.
// fundingRequired distinguishes failover targets (strict) from the primary
// provider (known-insufficient still blocks; unknown does not, preserving
// pre-Phase-6 primary behaviour where the provider itself rejects).
func CheckFunding(s FundingSnapshot, amountKobo int64, currency string, now time.Time, freshness time.Duration, fundingRequired bool) (decision string, blocking bool) {
	if !s.Known {
		if fundingRequired {
			return FundingUnknown, true
		}
		return FundingUnknown, false
	}
	if fundingRequired && !s.ProviderVerified {
		// Manually entered balances never authorize automatic failover.
		return FundingUnverifiedSource, true
	}
	if currency != "" && s.Currency != "" && !strings.EqualFold(s.Currency, currency) {
		return FundingCurrencyMismatch, true
	}
	if s.VerifiedAt != nil && freshness > 0 && now.Sub(*s.VerifiedAt) > freshness {
		// A KNOWN but stale snapshot blocks every provider (primary
		// included): acting on a balance observation older than the
		// freshness TTL is never safe when we have chosen to rely on
		// snapshots at all. (Unknown funding for the primary remains
		// non-blocking above — no snapshot was ever taken, so the
		// provider's own authoritative rejection decides.)
		return FundingStale, true
	}
	if s.AvailableKobo-s.ReservedKobo < amountKobo+s.FeeKobo+s.MinBufferKobo {
		return FundingInsufficient, true
	}
	return FundingSufficient, false
}

// Evaluate selects a provider for one unsubmitted routing decision.
// Existing submitted attempts are never moved: if req.ExistingProvider is
// set, the decision either keeps that provider or selects nobody.
func (e *Engine) Evaluate(ctx context.Context, req Request, descriptors []Descriptor) Decision {
	now := e.now()
	dec := Decision{
		IntentID:         req.IntentID,
		OriginalProvider: req.OriginalProvider,
		DecidedAt:        now,
	}
	if req.PrimaryProvider == "" {
		req.PrimaryProvider = e.cfg.PrimaryProvider
	}
	if req.OriginalProvider == "" {
		req.OriginalProvider = req.PrimaryProvider
	}
	if ctx != nil && ctx.Err() != nil {
		dec.Reason = "decision_timeout"
		return dec
	}

	// An already-submitted attempt is owned by its provider forever.
	if req.ExistingProvider != "" {
		dec.SelectedProvider = req.ExistingProvider
		dec.Reason = "existing_attempt_owned"
		for _, d := range descriptors {
			ev := e.evaluateOne(req, d, now)
			dec.Evaluations = append(dec.Evaluations, ev)
			if d.Name == req.ExistingProvider {
				dec.FundingDecision = ev.FundingDecision
			}
		}
		return dec
	}

	// Failover gate: previous outcome must be safely terminal/pre-submission.
	isFailover := false
	if req.PreviousOutcome != nil {
		dec.FailureClassification = ClassifyOutcome(*req.PreviousOutcome)
		dec.PreviousAttemptState = req.PreviousOutcome.State
		allowed, _ := FailoverAllowed(*req.PreviousOutcome)
		if !allowed {
			dec.Reason = "failover_not_allowed:" + dec.FailureClassification
			for _, d := range descriptors {
				dec.Evaluations = append(dec.Evaluations, e.evaluateOne(req, d, now))
			}
			return dec
		}
		isFailover = true
		if req.PreviousAttemptCount > e.cfg.MaxFailoverAttempts {
			dec.Reason = "max_failover_attempts_exceeded"
			for _, d := range descriptors {
				dec.Evaluations = append(dec.Evaluations, e.evaluateOne(req, d, now))
			}
			return dec
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.observePrimaryLocked(req.PrimaryProvider, descriptors, now)

	ordered := e.orderedCandidates(req, descriptors, now)
	for _, d := range ordered {
		ev := e.evaluateOne(req, d, now)
		// In a failover context (proven pre-submission rejection), the
		// original provider is excluded: automatic rerouting switches
		// providers, never immediately retries the rejected one. Manual
		// retries (FailoverContext=false, explicit user action) may
		// select the original provider again. Post-submission terminal
		// outcomes never reach this loop (denied at the gate above).
		if req.FailoverContext && req.PreviousOutcome != nil && d.Name == req.OriginalProvider {
			ev.Eligible = false
			ev.Reasons = []string{"original_provider_excluded_failover_context"}
		}
		dec.Evaluations = append(dec.Evaluations, ev)
		if dec.SelectedProvider == "" && ev.Eligible {
			dec.SelectedProvider = d.Name
			dec.FundingDecision = ev.FundingDecision
		}
	}
	if dec.SelectedProvider == "" {
		dec.Reason = "no_eligible_provider"
		return dec
	}
	dec.IsFailover = isFailover || dec.SelectedProvider != req.PrimaryProvider
	deferred := e.failbackDeferredLocked(req.PrimaryProvider, now)
	switch {
	case dec.SelectedProvider != req.PrimaryProvider && deferred && req.PreviousAttemptCount == 0:
		dec.Reason = "failback_deferred"
	case dec.SelectedProvider != req.PrimaryProvider && req.PreviousAttemptCount == 0:
		dec.Reason = "secondary_selected_pre_submission"
	case dec.SelectedProvider != req.PrimaryProvider:
		dec.Reason = "secondary_failover"
	default:
		if isFailover {
			dec.Reason = "primary_reselected"
		} else {
			dec.Reason = "primary_selected"
		}
	}
	return dec
}

// observePrimaryLocked tracks continuous primary health for hysteresis and
// records when the primary had to be skipped.
func (e *Engine) observePrimaryLocked(primary string, descriptors []Descriptor, now time.Time) {
	for _, d := range descriptors {
		if d.Name != primary {
			continue
		}
		healthy := d.Health == HealthHealthy && d.BreakerState != BreakerOpen
		if healthy {
			if _, ok := e.healthySince[d.Name]; !ok {
				e.healthySince[d.Name] = now
			}
		} else {
			delete(e.healthySince, d.Name)
			e.wasSkipped[d.Name] = true
		}
	}
}

func (e *Engine) failbackDeferredLocked(primary string, now time.Time) bool {
	if e.cfg.RecoveryStablePeriod <= 0 || !e.wasSkipped[primary] {
		return false
	}
	since, ok := e.healthySince[primary]
	if !ok {
		// Primary is not currently healthy: this is an outage selection,
		// not a deferred failback.
		return false
	}
	return now.Sub(since) < e.cfg.RecoveryStablePeriod
}

// orderedCandidates returns descriptors primary-first (secondary by
// priority), with failback deferral applied only while a recovered primary
// has not yet been continuously healthy for the stable period AND an
// eligible secondary exists (checked by the caller loop via eligibility;
// deferral simply reorders, eligibility still gates selection).
func (e *Engine) orderedCandidates(req Request, descriptors []Descriptor, now time.Time) []Descriptor {
	out := append([]Descriptor(nil), descriptors...)
	primary := req.PrimaryProvider
	sortDescriptors(out, primary, e.cfg.SecondaryPriority)
	if e.failbackDeferredLocked(primary, now) {
		// Keep a recovered-but-unstable primary behind eligible
		// secondaries for NEW intents only. Existing attempts never reach
		// this path (ExistingProvider guard above).
		var rest, prim []Descriptor
		for _, d := range out {
			if d.Name == primary {
				prim = append(prim, d)
			} else {
				rest = append(rest, d)
			}
		}
		if len(prim) > 0 && len(rest) > 0 {
			out = append(rest, prim...)
		}
	}
	return out
}

func sortDescriptors(ds []Descriptor, primary string, secondaryPriority int) {
	// Insertion sort: provider counts are tiny and determinism matters.
	prio := func(d Descriptor) int {
		if d.Name == primary {
			return 0
		}
		if d.Priority != 0 {
			return d.Priority
		}
		return secondaryPriority
	}
	for i := 1; i < len(ds); i++ {
		for j := i; j > 0; j-- {
			a, b := ds[j-1], ds[j]
			ka, kb := prio(a), prio(b)
			if kb < ka || (kb == ka && b.Name < a.Name) {
				ds[j-1], ds[j] = ds[j], ds[j-1]
			} else {
				break
			}
		}
	}
}

func (e *Engine) evaluateOne(req Request, d Descriptor, now time.Time) Evaluation {
	ev := Evaluation{Provider: d.Name, Priority: d.Priority}
	add := func(code string) { ev.Reasons = append(ev.Reasons, code) }

	isPrimary := d.Name == req.PrimaryProvider
	// A non-primary candidate is a failover target: strict rules apply.
	strict := !isPrimary

	if !d.Registered {
		add(ReasonNotRegistered)
	}
	if !d.Configured {
		add(ReasonNotConfigured)
	}
	if !d.Enabled {
		add(ReasonProviderDisabled)
	}
	if d.AdminDisabled {
		add(ReasonAdminDisabled)
	}
	if !d.TransferEnabled {
		add(ReasonTransferDisabled)
	}
	if strict && e.cfg.RequireVerification && !d.Verified {
		add(ReasonUnverified)
	}
	if req.Operation != "" && !d.Capabilities.Has(req.Operation) {
		add(ReasonMissingCapability)
	}
	switch d.Health {
	case HealthUnavailable:
		add(ReasonHealthUnavailable)
	case HealthUnknown:
		if strict {
			add(ReasonHealthUnknown)
		}
	case HealthHealthy, HealthDegraded, "":
		// degraded primary remains usable; a probe is not proof of payout
		// capability, which is why capability+funding+bank gates still apply.
	}
	if d.BreakerState == BreakerOpen {
		add(ReasonCircuitOpen)
	}
	if e.cfg.SandboxOnly && !d.IsSandbox {
		add(ReasonSandboxOnlyViolation)
	}
	if len(d.Currencies) == 0 || !containsFold(d.Currencies, req.Currency) {
		add(ReasonUnsupportedCurrency)
	}
	if req.AmountKobo <= 0 || (d.MinAmountKobo > 0 && req.AmountKobo < d.MinAmountKobo) ||
		(d.MaxAmountKobo > 0 && req.AmountKobo > d.MaxAmountKobo) {
		add(ReasonAmountOutOfRange)
	}
	// Bank compatibility. A registered recipient (Paystack) proves the
	// bank+account pair was validated by that provider at registration
	// time; otherwise an explicit verified mapping or a known bank set
	// is required. Monnify has neither a verified bank listing nor a
	// recipient registry in this codebase, so mapping verification is
	// the only path for it.
	mappingVerified := req.VerifiedBankFor != nil && req.VerifiedBankFor[d.Name]
	recipientProven := (d.BeneficiaryMode == ModeRecipientCode || d.BeneficiaryMode == ModeEither) &&
		req.HasRecipientCode && (req.RecipientProvider == "" || strings.EqualFold(req.RecipientProvider, d.Name))
	switch {
	case mappingVerified:
		// Authoritatively mapped for this beneficiary+provider.
	case recipientProven:
		// Recipient registration already validated this bank pair.
	case d.BankSupportKnown:
		if !containsFold(d.SupportedBanks, req.BankCode) {
			add(ReasonUnsupportedBank)
		}
	default:
		// No authoritative bank list (e.g. Monnify listing is unverified):
		// never invent one; the provider is ineligible for this payout.
		add(ReasonBankUnverified)
	}
	// Beneficiary mode compatibility.
	if !beneficiaryCompatible(d, req) {
		add(ReasonBeneficiaryIncompatible)
	}
	if d.RequiresAuthorization && !d.AuthorizationSatisfied {
		add(ReasonAuthorizationRequired)
	}

	// Funding. Optionally consult the in-memory book (mock providers).
	funding := d.Funding
	if e.book != nil {
		if snap, ok := e.book.Snapshot(d.Name); ok {
			if !funding.Known {
				funding = snap
			}
			funding.ReservedKobo = e.book.Reserved(d.Name)
		}
	}
	fdecision, fblocking := CheckFunding(funding, req.AmountKobo, req.Currency, now, e.cfg.FundingFreshness, strict)
	ev.FundingDecision = fdecision
	if fblocking {
		switch fdecision {
		case FundingUnknown:
			add(ReasonFundingUnknown)
		case FundingStale:
			add(ReasonFundingStale)
		case FundingInsufficient:
			add(ReasonFundingInsufficient)
		case FundingCurrencyMismatch:
			add(ReasonFundingCurrencyMismatch)
		case FundingUnverifiedSource:
			add(ReasonFundingUnverifiedSource)
		default:
			add(ReasonFundingInsufficient)
		}
	}

	ev.Eligible = len(ev.Reasons) == 0
	if ev.Eligible && len(ev.Reasons) == 0 {
		ev.Reasons = []string{ReasonOK}
	}
	return ev
}

func beneficiaryCompatible(d Descriptor, req Request) bool {
	switch d.BeneficiaryMode {
	case ModeRecipientCode:
		if !req.HasRecipientCode {
			return false
		}
		// A recipient code issued by another provider must never be sent.
		return req.RecipientProvider == "" || strings.EqualFold(req.RecipientProvider, d.Name)
	case ModeExplicitDestination:
		return req.HasExplicitDestination
	case ModeEither:
		if req.HasRecipientCode && req.RecipientProvider != "" &&
			!strings.EqualFold(req.RecipientProvider, d.Name) {
			// The code itself is unusable here, but an explicit
			// destination may still be usable.
			return req.HasExplicitDestination
		}
		return req.HasRecipientCode || req.HasExplicitDestination
	default:
		return false
	}
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(v)) {
			return true
		}
	}
	return false
}

// Beneficiary is the provider-neutral destination input for
// PrepareDestination. It is never logged by routing code.
type Beneficiary struct {
	AccountNumber     string
	BankCode          string
	AccountName       string
	RecipientCode     string
	RecipientProvider string
}

// PrepareDestination builds the provider-appropriate transfer destination.
// Paystack recipient codes are never sent to a provider that expects an
// explicit destination, and explicit destinations are never substituted
// for a registered recipient where the provider requires one.
func PrepareDestination(provider, mode string, b Beneficiary) (recipientCode string, dest *gateway.TransferDestination, err error) {
	switch mode {
	case ModeRecipientCode:
		if b.RecipientCode == "" {
			return "", nil, fmt.Errorf("%w: provider %s requires a registered recipient", ErrBeneficiaryIncompatible, provider)
		}
		if b.RecipientProvider != "" && !strings.EqualFold(b.RecipientProvider, provider) {
			return "", nil, fmt.Errorf("%w: recipient was issued by %s, not %s", ErrBeneficiaryIncompatible, b.RecipientProvider, provider)
		}
		return b.RecipientCode, nil, nil
	case ModeExplicitDestination:
		if b.AccountNumber == "" || b.BankCode == "" || b.AccountName == "" {
			return "", nil, fmt.Errorf("%w: provider %s requires explicit account number, bank code and account name", ErrBeneficiaryIncompatible, provider)
		}
		// RecipientCode is deliberately never copied across providers.
		return "", &gateway.TransferDestination{
			AccountNumber: b.AccountNumber, BankCode: b.BankCode, AccountName: b.AccountName,
		}, nil
	case ModeEither:
		if b.RecipientCode != "" && (b.RecipientProvider == "" || strings.EqualFold(b.RecipientProvider, provider)) {
			return b.RecipientCode, nil, nil
		}
		if b.AccountNumber != "" && b.BankCode != "" && b.AccountName != "" {
			return "", &gateway.TransferDestination{
				AccountNumber: b.AccountNumber, BankCode: b.BankCode, AccountName: b.AccountName,
			}, nil
		}
		return "", nil, fmt.Errorf("%w: provider %s requires a recipient or explicit destination", ErrBeneficiaryIncompatible, provider)
	default:
		return "", nil, fmt.Errorf("%w: unknown beneficiary mode %q", ErrBeneficiaryIncompatible, mode)
	}
}

// ErrBeneficiaryIncompatible marks a cross-provider beneficiary misuse.
var ErrBeneficiaryIncompatible = errors.New("routing: beneficiary incompatible with provider")

// FundingBook is a single-process funding allocator for mock providers and
// tests. It makes concurrent Reserve calls safe within one process. It is
// NOT a substitute for the database reservations used in production
// (migration 00007), which protect across workers and restarts.
type FundingBook struct {
	mu           sync.Mutex
	snapshots    map[string]FundingSnapshot
	reservations map[string]map[string]int64 // provider -> intentKey -> amount+fee
}

// NewFundingBook builds an empty book.
func NewFundingBook() *FundingBook {
	return &FundingBook{
		snapshots:    map[string]FundingSnapshot{},
		reservations: map[string]map[string]int64{},
	}
}

// SetSnapshot records an authoritative funding observation.
func (b *FundingBook) SetSnapshot(provider string, s FundingSnapshot) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.snapshots[provider] = s
}

// Snapshot returns a provider snapshot from the book.
func (b *FundingBook) Snapshot(provider string) (FundingSnapshot, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.snapshots[provider]
	return s, ok
}

// Reserved returns the total held reservations for a provider.
func (b *FundingBook) Reserved(provider string) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	var total int64
	for _, v := range b.reservations[provider] {
		total += v
	}
	return total
}

// Reserve atomically allocates amount+fee against verified funding.
// Duplicate reservations for the same intent key are rejected.
func (b *FundingBook) Reserve(provider, intentKey string, amountKobo int64, now time.Time, freshness time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.snapshots[provider]
	if !ok || !s.Known {
		return fmt.Errorf("%w: %s funding unknown", ErrInsufficientFundingBook, provider)
	}
	if s.VerifiedAt != nil && freshness > 0 && now.Sub(*s.VerifiedAt) > freshness {
		return fmt.Errorf("%w: %s funding stale", ErrInsufficientFundingBook, provider)
	}
	if b.reservations[provider] == nil {
		b.reservations[provider] = map[string]int64{}
	}
	if _, dup := b.reservations[provider][intentKey]; dup {
		return fmt.Errorf("%w: duplicate reservation for intent", ErrInsufficientFundingBook)
	}
	var held int64
	for _, v := range b.reservations[provider] {
		held += v
	}
	need := amountKobo + s.FeeKobo
	if s.AvailableKobo-held < need+s.MinBufferKobo {
		return fmt.Errorf("%w: %s insufficient funding", ErrInsufficientFundingBook, provider)
	}
	b.reservations[provider][intentKey] = need
	return nil
}

// Release frees a reservation without consuming it.
func (b *FundingBook) Release(provider, intentKey string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.reservations[provider], intentKey)
}

// Consume frees a reservation because the provider executed the transfer.
func (b *FundingBook) Consume(provider, intentKey string) { b.Release(provider, intentKey) }

// ErrInsufficientFundingBook marks funding-book allocation failures.
var ErrInsufficientFundingBook = errors.New("routing: funding book allocation refused")
