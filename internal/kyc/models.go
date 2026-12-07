// Package kyc integrates Nigerian identity verification (Bytid) and enforces
// tiered transaction limits. Raw NIN/BVN values are never persisted or logged.
package kyc

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Verification statuses.
const (
	StatusPending  = "pending"
	StatusVerified = "verified"
	StatusRejected = "rejected"
	StatusFailed   = "failed"
)

// Identity types.
const (
	IDTypeNIN      = "nin"
	IDTypeBVN      = "bvn"
	IDTypeLiveness = "liveness"
)

// ProviderBytid is the active KYC provider. Historical rows may carry other
// provider values; they are preserved untouched.
const ProviderBytid = "bytid"

// Verification is one KYC attempt. IdentifierMasked is e.g. "****1234".
type Verification struct {
	ID                uuid.UUID `json:"id"`
	UserID            uuid.UUID `json:"user_id"`
	Provider          string    `json:"provider"`
	IDType            string    `json:"id_type"`
	IdentifierMasked  string    `json:"identifier_masked"`
	Status            string    `json:"status"`
	ProviderReference *string   `json:"provider_reference,omitempty"`
	// IdentifierFingerprint is the versioned keyed-HMAC fingerprint of the
	// normalized identifier (never the raw number). Empty for historical
	// masked-only records, which are never treated as securely bound.
	IdentifierFingerprint string `json:"-"` // never serialized: binding material, owner-facing API has no need for it
	// Authoritative demographics snapshot returned by the provider at
	// verification time (not user-supplied). Empty for legacy records.
	VerifiedFirstName string `json:"verified_first_name,omitempty"`
	VerifiedLastName  string `json:"verified_last_name,omitempty"`
	VerifiedDOB       string `json:"verified_dob,omitempty"`
	// ProviderVerificationID is Bytid's verification (or liveness session) id.
	ProviderVerificationID *string        `json:"provider_verification_id,omitempty"`
	FaceMatchStatus        *string        `json:"face_match_status,omitempty"`
	LivenessStatus         *string        `json:"liveness_status,omitempty"`
	TierAwarded            *int           `json:"tier_awarded,omitempty"`
	FailureReason          *string        `json:"failure_reason,omitempty"`
	Metadata               map[string]any `json:"metadata,omitempty"`
	CreatedAt              time.Time      `json:"created_at"`
	UpdatedAt              time.Time      `json:"updated_at"`
}

// Errors returned by the KYC service.
var (
	ErrNotConfigured        = errors.New("kyc provider is not configured")
	ErrInvalidIdentifier    = errors.New("invalid identity number")
	ErrVerificationRejected = errors.New("identity verification was rejected")
	ErrVerificationFailed   = errors.New("identity verification could not be completed")
	ErrInvalidWebhook       = errors.New("invalid kyc webhook")
	ErrInvalidLiveness      = errors.New("invalid liveness session request")
	ErrLimitExceeded        = errors.New("transaction limit exceeded")
)

// Limit is the transaction policy for one tier.
type Limit struct {
	PayoutPerTransactionKobo int64
	PayoutDailyKobo          int64
	DepositDailyKobo         int64
}

// Limits maps KYC tiers to policy.
type Limits struct {
	Tiers [4]Limit
}

// CheckPayout enforces per-transaction and daily payout limits for a tier.
func (l Limits) CheckPayout(tier int, amountKobo, dailySoFarKobo int64) error {
	if tier < 0 || tier > 3 {
		tier = 0
	}
	t := l.Tiers[tier]
	if t.PayoutPerTransactionKobo <= 0 || amountKobo > t.PayoutPerTransactionKobo {
		return ErrLimitExceeded
	}
	if dailySoFarKobo+amountKobo > t.PayoutDailyKobo {
		return ErrLimitExceeded
	}
	return nil
}

// MaskIdentifier hides all but the last four characters of an identity number.
func MaskIdentifier(v string) string {
	if len(v) <= 4 {
		return "****"
	}
	return "****" + v[len(v)-4:]
}
