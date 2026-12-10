package split

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Rule is a user-configured allocation rule.
type Rule struct {
	ID            uuid.UUID  `json:"id"`
	UserID        uuid.UUID  `json:"user_id"`
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	AmountKobo    *int64     `json:"amount_kobo,omitempty"`
	PercentageBps *int       `json:"percentage_bps,omitempty"`
	BeneficiaryID *uuid.UUID `json:"beneficiary_id,omitempty"`
	Priority      int        `json:"priority"`
	IsActive      bool       `json:"is_active"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// Execution is a recorded split run.
type Execution struct {
	ID                 uuid.UUID    `json:"id"`
	UserID             uuid.UUID    `json:"user_id"`
	SalaryDepositID    *uuid.UUID   `json:"salary_deposit_id,omitempty"`
	Reference          string       `json:"reference"`
	Source             string       `json:"source"`
	IncomingAmountKobo int64        `json:"incoming_amount_kobo"`
	TotalAllocatedKobo int64        `json:"total_allocated_kobo"`
	RemainderKobo      int64        `json:"remainder_kobo"`
	Status             string       `json:"status"`
	Error              *string      `json:"error,omitempty"`
	CreatedAt          time.Time    `json:"created_at"`
	UpdatedAt          time.Time    `json:"updated_at"`
	CompletedAt        *time.Time   `json:"completed_at,omitempty"`
	Allocations        []Allocation `json:"allocations,omitempty"`
}

// Allocation is one destination line of a split execution.
type Allocation struct {
	ID                  uuid.UUID  `json:"id"`
	ExecutionID         uuid.UUID  `json:"execution_id"`
	RuleID              *uuid.UUID `json:"rule_id,omitempty"`
	BeneficiaryID       *uuid.UUID `json:"beneficiary_id,omitempty"`
	DestinationWalletID *uuid.UUID `json:"destination_wallet_id,omitempty"`
	Kind                string     `json:"kind"`
	AmountKobo          int64      `json:"amount_kobo"`
	Status              string     `json:"status"`
	Error               *string    `json:"error,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// Execution statuses.
const (
	ExecutionPending         = "pending"
	ExecutionProcessing      = "processing"
	ExecutionCompleted       = "completed"
	ExecutionPartiallyFailed = "partially_failed"
	ExecutionFailed          = "failed"
)

// Allocation statuses.
const (
	AllocationPending    = "pending"
	AllocationProcessing = "processing"
	AllocationSucceeded  = "succeeded"
	AllocationFailed     = "failed"
)

// Phase 16 risk-hold sentinels (defined here so the split handler can
// map them without importing payout).
var (
	ErrRiskHoldWhole   = errors.New("risk: distribution held pending additional controls")
	ErrRiskHeldDeposit = errors.New("risk: deposit under velocity restriction")
)

// Rule/execution errors.
var (
	ErrRuleNotFound           = errors.New("split rule not found")
	ErrInvalidRuleInput       = errors.New("invalid split rule")
	ErrConflictingAllocations = errors.New("split rules allocate more than 100%")
	ErrBeneficiaryNotFound    = errors.New("split rule beneficiary not found")
	ErrExecutionNotFound      = errors.New("split execution not found")
	ErrExecutionInProgress    = errors.New("split execution already in progress")
)
