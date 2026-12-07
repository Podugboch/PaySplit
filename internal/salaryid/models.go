// Package salaryid implements the Phase 10C.1 salary-identification and
// provenance foundation: deposit classification state, trusted payroll
// sources, evidence snapshots, and deposit-level provenance primitives
// (allocation, consumption/reservation, restoration, reversal deficits).
//
// FOUNDATION ONLY (Phase 10C.1): nothing in this package is wired into
// live distribution paths yet. No production caller invokes these
// primitives from webhook, payout, scheduler, or manual-execution flows;
// activation is a later phase (10C.2+) after owner approval. See
// docs/SALARY_IDENTIFICATION_DESIGN.md and
// docs/PHASE_10C1_IMPLEMENTATION_REPORT.md.
//
// Lock-ordering contract for every primitive (design §5.6):
// salary_deposits rows (ascending id) -> user_provenance_balances row ->
// collection wallet (caller's subsequent locks) -> split/payout rows.
// All primitives run inside the caller's transaction; provider calls
// never happen inside these transactions.
package salaryid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/google/uuid"
)

// Classification states for salary_deposits.classification_status.
const (
	ClassPendingEvidence = "pending_evidence"
	ClassAwaitingConfirm = "awaiting_confirmation"
	ClassSalaryEligible  = "salary_eligible"
	ClassNonSalary       = "non_salary_confirmed"
	ClassHeldReversed    = "held_reversed"
)

// Provenance buckets.
const (
	BucketIdentified  = "identified"
	BucketUnconfirmed = "unconfirmed"
	BucketDeficit     = "deficit"
)

// Provenance entry kinds. amount_kobo is always the SIGNED delta of the
// entry's bucket: credits/restores/reclassify-in are positive in their
// bucket; consumption/reclassify-out/reversal debits are negative in
// their bucket; deficit entries are positive when deficit increases
// (reversal_debit into deficit) and negative when covered.
const (
	KindCreditUnconfirmed         = "credit_unconfirmed"
	KindReclassifyToIdentified    = "reclassify_to_identified"
	KindReclassifyFromUnconfirmed = "reclassify_from_unconfirmed"
	KindConsumeIdentified         = "consume_identified"
	KindConsumeUnconfirmed        = "consume_unconfirmed"
	KindRestoreIdentified         = "restore_identified"
	KindRestoreUnconfirmed        = "restore_unconfirmed"
	KindReversalDebit             = "reversal_debit"
	KindDeficitCovered            = "deficit_covered"
)

// Sentinel errors.
var (
	ErrInvalidAmount           = errors.New("salaryid: amount must be positive")
	ErrInsufficientIdentified  = errors.New("salaryid: insufficient identified provenance")
	ErrInsufficientUnconfirmed = errors.New("salaryid: insufficient unconfirmed provenance")
	ErrOwnership               = errors.New("salaryid: record does not belong to user")
	ErrInvalidTransition       = errors.New("salaryid: invalid classification transition")
	ErrNothingToAllocate       = errors.New("salaryid: nothing unconsumed to allocate")
	ErrDepositNotFound         = errors.New("salaryid: deposit not found")
	ErrPayrollSourceNotFound   = errors.New("salaryid: payroll source not found")
	ErrEntryNotFound           = errors.New("salaryid: provenance entry not found")
	ErrTierInsufficient        = errors.New("salaryid: ownership verification (tier >= 2) required")
	ErrInsufficientEvidence    = errors.New("salaryid: insufficient sender evidence")
	ErrInvalidEntryKind        = errors.New("salaryid: entry is not a consumption entry")
	ErrConflict                = errors.New("salaryid: conflicting existing record")
)

// Balances is one user's provenance counter row.
type Balances struct {
	UserID                uuid.UUID `json:"user_id"`
	IdentifiedUnconsumed  int64     `json:"identified_unconsumed_kobo"`
	UnconfirmedUnconsumed int64     `json:"unconfirmed_unconsumed_kobo"`
	Deficit               int64     `json:"deficit_kobo"`
}

// SpendableIdentified returns identified funds actually available for
// distribution after covering any reversal deficit.
func (b *Balances) SpendableIdentified() int64 {
	v := b.IdentifiedUnconsumed - b.Deficit
	if v < 0 {
		return 0
	}
	return v
}

// PayrollSource is an owner-confirmed trusted payroll source (profile).
type PayrollSource struct {
	ID          uuid.UUID `json:"id"`
	UserID      uuid.UUID `json:"user_id"`
	Provider    string    `json:"provider"`
	Fingerprint string    `json:"sender_fingerprint"`
	// Fingerprints is the full set of equivalent stored forms of this
	// sender identity across the HMAC key ring (migration 00016, B17).
	// Internal only: never serialized (the single primary Fingerprint
	// above remains the API representation).
	Fingerprints     []string `json:"-"`
	SenderBank       string   `json:"sender_bank"`
	DisplayName      string   `json:"display_name"`
	NarrationPattern string   `json:"narration_pattern"`
	AmountMinKobo    *int64   `json:"amount_min_kobo,omitempty"`
	AmountMaxKobo    *int64   `json:"amount_max_kobo,omitempty"`
	IsActive         bool     `json:"is_active"`
}

// Entry is one append-only provenance ledger row.
type Entry struct {
	ID               uuid.UUID  `json:"id"`
	UserID           uuid.UUID  `json:"user_id"`
	SalaryDepositID  *uuid.UUID `json:"salary_deposit_id,omitempty"`
	PayrollSourceID  *uuid.UUID `json:"payroll_source_id,omitempty"`
	SplitExecutionID *uuid.UUID `json:"split_execution_id,omitempty"`
	Kind             string     `json:"kind"`
	Bucket           string     `json:"bucket"`
	AmountKobo       int64      `json:"amount_kobo"` // signed delta of bucket
	Reference        string     `json:"reference"`
}

// Consumption is one deposit's portion of a Consume call.
type Consumption struct {
	DepositID  uuid.UUID
	AmountKobo int64
	EntryID    uuid.UUID
}

// EvidenceSnapshot is the provider-reported sender evidence captured for a
// deposit. Raw sender account numbers are never stored; only the HMAC
// fingerprint (see FingerprintSenderAccount) and last-4 are persisted by
// callers using this struct's fields.
type EvidenceSnapshot struct {
	Provider            string
	SenderName          string
	SenderBank          string
	SenderAccountNumber string // sensitive: fingerprint it, never persist raw
	Narration           string
}

// FingerprintSenderAccount derives the stored sender fingerprint:
// HMAC-SHA256(key, provider|bank|digits-only-account). Returns "" when
// the account number is empty (evidence absent — never fabricate one).
func FingerprintSenderAccount(key, provider, bank, accountNumber string) string {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, accountNumber)
	if digits == "" || key == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(strings.ToLower(provider) + "|" + bank + "|" + digits))
	return hex.EncodeToString(mac.Sum(nil))
}

// AccountLast4 returns the display-safe last four digits of an account
// number ("" when fewer than 4 digits are present).
func AccountLast4(accountNumber string) string {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, accountNumber)
	if len(digits) < 4 {
		return ""
	}
	return digits[len(digits)-4:]
}
