// Package payout orchestrates salary deposits, split execution and Paystack
// transfers, including duplicate prevention, retries and reconciliation.
package payout

import (
	"errors"
	"time"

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
	ID                uuid.UUID  `json:"id"`
	UserID            uuid.UUID  `json:"user_id"`
	ExecutionID       uuid.UUID  `json:"execution_id"`
	AllocationID      uuid.UUID  `json:"allocation_id"`
	BeneficiaryID     uuid.UUID  `json:"beneficiary_id"`
	AmountKobo        int64      `json:"amount_kobo"`
	Reference         string     `json:"reference"`
	Provider          string     `json:"provider"`
	RecipientCode     string     `json:"-"`
	Status            string     `json:"status"`
	TransferCode      *string    `json:"transfer_code,omitempty"`
	ProviderReference *string    `json:"provider_reference,omitempty"`
	Attempts          int        `json:"attempts"`
	LastError         *string    `json:"last_error,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	ProcessedAt       *time.Time `json:"processed_at,omitempty"`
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
}

// Errors returned by the payout service.
var (
	ErrPayoutNotFound      = errors.New("payout not found")
	ErrPayoutNotRetryable  = errors.New("payout is not retryable")
	ErrProviderUnavailable = errors.New("payment provider is not configured")
	ErrDepositNotFound     = errors.New("salary deposit not found")
	ErrDuplicateReference  = errors.New("duplicate provider reference")
)
