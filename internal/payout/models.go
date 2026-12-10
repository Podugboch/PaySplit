// Package payout orchestrates salary deposits, split execution and Paystack
// transfers, including duplicate prevention, retries and reconciliation.
package payout

import (
	"errors"
	"time"

	"github.com/Podugboch/PaySplit/internal/split"
	"github.com/google/uuid"
)

// Payout statuses.
const (
	StatusPending    = "pending"
	StatusProcessing = "processing"
	StatusSuccess    = "success"
	StatusFailed     = "failed"
	StatusReversed   = "reversed"
)

// Payout is an outgoing bank transfer.
type Payout struct {
	ID            uuid.UUID `json:"id"`
	UserID        uuid.UUID `json:"user_id"`
	ExecutionID   uuid.UUID `json:"execution_id"`
	AllocationID  uuid.UUID `json:"allocation_id"`
	BeneficiaryID uuid.UUID `json:"beneficiary_id"`
	AmountKobo    int64     `json:"amount_kobo"`
	Reference     string    `json:"reference"`
	Provider      string    `json:"provider"`
	RecipientCode string    `json:"-"`
	// Phase 16 hardening: destination snapshot at creation, revalidated
	// at worker submission (version mismatch or recipient change blocks).
	BeneficiaryVersion int        `json:"beneficiary_version,omitempty"`
	DestinationDigest  string     `json:"-"`
	Status             string     `json:"status"`
	TransferCode       *string    `json:"transfer_code,omitempty"`
	ProviderReference  *string    `json:"provider_reference,omitempty"`
	Attempts           int        `json:"attempts"`
	LastError          *string    `json:"last_error,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	ProcessedAt        *time.Time `json:"processed_at,omitempty"`
}

// SalaryDeposit is an incoming salary payment.
type SalaryDeposit struct {
	ID                uuid.UUID  `json:"id"`
	UserID            uuid.UUID  `json:"user_id"`
	AmountKobo        int64      `json:"amount_kobo"`
	Provider          string     `json:"provider"`
	ProviderReference string     `json:"provider_reference"`
	Status            string     `json:"status"`
	PaidAt            *time.Time `json:"paid_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	// ClassificationStatus is the Phase 10C salary-identification state
	// (pending_evidence / awaiting_confirmation / salary_eligible /
	// non_salary_confirmed / held_reversed). Automatic distribution is
	// gated on salary_eligible (Phase 10C.3).
	ClassificationStatus string `json:"classification_status"`
	// RiskHold is the Phase 16 deposit-velocity distribution hold
	// (DepositDailyKobo): crediting already happened (provider fact);
	// automatic distribution is held until owner confirmation.
	RiskHold bool `json:"risk_hold,omitempty"`
	// SourceWebhookEventID is the originating webhook event (Phase 18
	// conflict-serialization boundary); nil for reconciled deposits.
	SourceWebhookEventID *uuid.UUID `json:"-"`
}

// Payment intent states. An intent is the canonical record of a provider
// operation; "unknown" means the provider outcome is not yet authoritative
// (for example a network timeout after the request was sent). Funds stay
// reserved until a terminal state is confirmed.
const (
	IntentCreated    = "created"
	IntentSubmitted  = "submitted"
	IntentProcessing = "processing"
	IntentUnknown    = "unknown"
	IntentSucceeded  = "succeeded"
	IntentFailed     = "failed"
	IntentReversed   = "reversed"
)

// TerminalIntent reports whether state is final.
func TerminalIntent(state string) bool {
	return state == IntentSucceeded || state == IntentFailed || state == IntentReversed
}

// PaymentIntent is the canonical provider-operation record for a payout.
type PaymentIntent struct {
	ID                uuid.UUID  `json:"id"`
	UserID            uuid.UUID  `json:"user_id"`
	PayoutID          *uuid.UUID `json:"payout_id,omitempty"`
	Kind              string     `json:"kind"`
	State             string     `json:"state"`
	AmountKobo        int64      `json:"amount_kobo"`
	Provider          *string    `json:"provider,omitempty"`
	ProviderReference *string    `json:"provider_reference,omitempty"`
	CurrentAttemptID  *uuid.UUID `json:"current_attempt_id,omitempty"`
	LastError         *string    `json:"last_error,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	ResolvedAt        *time.Time `json:"resolved_at,omitempty"`
}

// PaymentAttempt is one provider submission for an intent.
type PaymentAttempt struct {
	ID                uuid.UUID `json:"id"`
	IntentID          uuid.UUID `json:"intent_id"`
	AttemptNo         int       `json:"attempt_no"`
	Provider          string    `json:"provider"`
	ProviderReference string    `json:"provider_reference"`
	State             string    `json:"state"`
	ProviderStatus    *string   `json:"provider_status,omitempty"`
	ErrorClass        *string   `json:"error_class,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Errors returned by the payout service.
var (
	ErrPayoutNotFound      = errors.New("payout not found")
	ErrPayoutNotRetryable  = errors.New("payout is not retryable")
	ErrProviderUnavailable = errors.New("payment provider is not configured")
	ErrDepositNotFound     = errors.New("salary deposit not found")
	ErrDuplicateReference  = errors.New("duplicate provider reference")
	ErrIntentNotFound      = errors.New("payment intent not found")
	// ErrNoEligibleProvider means routing found no safe provider before any
	// submission. No financial call was made and funds stay reserved; the
	// job may be retried when provider conditions change.
	ErrNoEligibleProvider = errors.New("no eligible payment provider")
	// ErrContradictoryEvidence means a critical discrepancy (e.g. late
	// provider success after a terminal failure) is unresolved for this
	// payout: retrying could duplicate an external payment, so no funds
	// are debited and no submission is made until an administrator
	// resolves the discrepancy.
	ErrContradictoryEvidence = errors.New("contradictory provider evidence requires administrator reconciliation")
	ErrApprovalRequired      = errors.New("payout: approval intent required for retry")
	// ErrOwnershipEvidenceRequired means tier < 2 (no liveness-backed
	// ownership evidence): payouts/retries are refused regardless of the
	// numeric tier limits configuration.
	ErrOwnershipEvidenceRequired = errors.New("ownership verification (face match with liveness) is required before payouts")
	// Phase 16 risk decisions (intent/evidence never burned on these).
	ErrRiskBlocked = errors.New("risk: payout blocked")
	ErrRiskHold    = errors.New("risk: payout held pending additional controls")
	// Aliases of the split-package sentinels (single error identity).
	ErrRiskHeldDeposit = split.ErrRiskHeldDeposit
	ErrRiskHoldWhole   = split.ErrRiskHoldWhole
)
