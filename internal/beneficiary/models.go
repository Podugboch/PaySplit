// Package beneficiary manages payout recipients and their validated bank
// accounts.
package beneficiary

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Beneficiary is a saved payout destination.
type Beneficiary struct {
	ID            uuid.UUID  `json:"id"`
	UserID        uuid.UUID  `json:"user_id"`
	Name          string     `json:"name"`
	BankCode      string     `json:"bank_code"`
	BankName      string     `json:"bank_name"`
	AccountNumber string     `json:"account_number"`
	AccountName   string     `json:"account_name"`
	RecipientCode *string    `json:"recipient_code,omitempty"`
	Status        string     `json:"status"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	DeletedAt     *time.Time `json:"-"`
	// Phase 16 destination binding: version increments on every
	// material (bank/account) change; digest is keyed HMAC material,
	// never serialized.
	FirstSeenAt          time.Time  `json:"first_seen_at"`
	DestinationVersion   int        `json:"destination_version"`
	DestinationChangedAt *time.Time `json:"destination_changed_at,omitempty"`
	DestinationDigest    string     `json:"-"`
}

// Beneficiary errors.
var (
	ErrNotFound            = errors.New("beneficiary not found")
	ErrProviderUnavailable = errors.New("banking provider is not configured")
	ErrInvalidAccount      = errors.New("invalid bank account")
	ErrDuplicate           = errors.New("beneficiary already exists")
	// Phase 16 risk holds on the beneficiary lifecycle (enforce mode).
	ErrRiskHold    = errors.New("beneficiary: risk hold")
	ErrRiskBlocked = errors.New("beneficiary: risk blocked")
)
