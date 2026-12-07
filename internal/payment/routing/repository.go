package routing

import (
	"context"
	"encoding/json"
	"time"

	"errors"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists routing decisions, funding snapshots/reservations,
// provider operational status and beneficiary mappings (migration 00007).
// All methods accept a Querier so payout transactions can persist a
// decision, an attempt and a funding reservation atomically BEFORE any
// external financial call.
type Repository struct{}

// NewRepository builds a routing repository.
func NewRepository() *Repository { return &Repository{} }

// DecisionRecord is a persisted routing decision.
type DecisionRecord struct {
	ID                    uuid.UUID    `json:"id"`
	IntentID              uuid.UUID    `json:"intent_id"`
	AttemptID             *uuid.UUID   `json:"attempt_id,omitempty"`
	OriginalProvider      string       `json:"original_provider"`
	SelectedProvider      *string      `json:"selected_provider,omitempty"`
	Decision              string       `json:"decision"`
	Reason                string       `json:"reason"`
	FailureClassification *string      `json:"failure_classification,omitempty"`
	Eligibility           []Evaluation `json:"eligibility"`
	FundingDecision       *string      `json:"funding_decision,omitempty"`
	PreviousAttemptState  *string      `json:"previous_attempt_state,omitempty"`
	Actor                 string       `json:"actor"`
	CreatedAt             time.Time    `json:"created_at"`
}

// decisionKind derives the stored decision label.
func decisionKind(d Decision) string {
	if d.SelectedProvider == "" {
		return "no_provider"
	}
	if d.IsFailover {
		return "failover"
	}
	if stringsContains(d.Reason, "failback") {
		return "failback"
	}
	return "selected"
}

func stringsContains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// InsertDecision persists a routing decision. It contains no credentials,
// account numbers or identity data by construction (see Request).
func (r *Repository) InsertDecision(ctx context.Context, q database.Querier, intentID uuid.UUID, attemptID *uuid.UUID, d Decision) (uuid.UUID, error) {
	elig, _ := json.Marshal(d.Evaluations)
	var sel, fc, fd, prev *string
	if d.SelectedProvider != "" {
		sel = &d.SelectedProvider
	}
	if d.FailureClassification != "" {
		fc = &d.FailureClassification
	}
	if d.FundingDecision != "" {
		fd = &d.FundingDecision
	}
	if d.PreviousAttemptState != "" {
		prev = &d.PreviousAttemptState
	}
	orig := d.OriginalProvider
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO routing_decisions
		(intent_id, attempt_id, original_provider, selected_provider, decision, reason,
		 failure_classification, eligibility, funding_decision, previous_attempt_state, actor)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'worker')
		RETURNING id`, intentID, attemptID, orig, sel, decisionKind(d), d.Reason, fc, elig, fd, prev).Scan(&id)
	return id, database.MapError(err)
}

const decisionColumns = `id, intent_id, attempt_id, original_provider, selected_provider, decision,
	reason, failure_classification, eligibility, funding_decision, previous_attempt_state, actor, created_at`

func scanDecision(row interface {
	Scan(...any) error
}) (*DecisionRecord, error) {
	var d DecisionRecord
	var elig []byte
	err := row.Scan(&d.ID, &d.IntentID, &d.AttemptID, &d.OriginalProvider, &d.SelectedProvider,
		&d.Decision, &d.Reason, &d.FailureClassification, &elig, &d.FundingDecision,
		&d.PreviousAttemptState, &d.Actor, &d.CreatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	if len(elig) > 0 {
		_ = json.Unmarshal(elig, &d.Eligibility)
	}
	if d.Eligibility == nil {
		d.Eligibility = []Evaluation{}
	}
	return &d, nil
}

// ListDecisions returns decisions for an intent (or the latest failovers when
// intentID is nil and failoversOnly is true).
func (r *Repository) ListDecisions(ctx context.Context, q database.Querier, intentID *uuid.UUID, failoversOnly bool, limit int) ([]DecisionRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := q.Query(ctx, `SELECT `+decisionColumns+` FROM routing_decisions
		WHERE ($1::uuid IS NULL OR intent_id = $1)
		  AND (NOT $2 OR decision = 'failover')
		ORDER BY created_at DESC LIMIT $3`, intentID, failoversOnly, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]DecisionRecord, 0)
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, database.MapError(rows.Err())
}

// GetDecision loads one decision.
func (r *Repository) GetDecision(ctx context.Context, q database.Querier, id uuid.UUID) (*DecisionRecord, error) {
	return scanDecision(q.QueryRow(ctx, `SELECT `+decisionColumns+` FROM routing_decisions WHERE id = $1`, id))
}

// ProviderStatus is administrator-controlled operational state. It can only
// restrict eligibility or record sandbox verification; it never bypasses
// configuration, funding, bank or circuit gates in the engine.
type ProviderStatus struct {
	Provider       string    `json:"provider"`
	AdminDisabled  bool      `json:"admin_disabled"`
	Verified       bool      `json:"verified"`
	DisabledReason *string   `json:"disabled_reason,omitempty"`
	UpdatedBy      *string   `json:"updated_by,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// GetProviderStatus returns the stored status, defaulting safely
// (not disabled, unverified) when no row exists.
func (r *Repository) GetProviderStatus(ctx context.Context, q database.Querier, provider string) (ProviderStatus, error) {
	var s ProviderStatus
	s.Provider = provider
	err := q.QueryRow(ctx, `SELECT provider, admin_disabled, verified, disabled_reason, updated_by, updated_at
		FROM provider_routing_status WHERE provider = $1`, provider).
		Scan(&s.Provider, &s.AdminDisabled, &s.Verified, &s.DisabledReason, &s.UpdatedBy, &s.UpdatedAt)
	if err != nil {
		if isNoRows(err) {
			return s, nil
		}
		return s, database.MapError(err)
	}
	return s, nil
}

// UpsertProviderStatus updates admin-controlled status.
func (r *Repository) UpsertProviderStatus(ctx context.Context, q database.Querier, s ProviderStatus) error {
	_, err := q.Exec(ctx, `INSERT INTO provider_routing_status
		(provider, admin_disabled, verified, disabled_reason, updated_by)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (provider) DO UPDATE SET admin_disabled = EXCLUDED.admin_disabled,
			verified = EXCLUDED.verified, disabled_reason = EXCLUDED.disabled_reason,
			updated_by = EXCLUDED.updated_by, updated_at = now()`,
		s.Provider, s.AdminDisabled, s.Verified, s.DisabledReason, s.UpdatedBy)
	return database.MapError(err)
}

// LatestFunding returns the newest funding snapshot for a provider+currency.
// ProviderVerified is derived from the stored source: only balances
// retrieved from the provider's documented API ('provider_api') count as
// provider-verified; operator-entered balances never authorize failover.
func (r *Repository) LatestFunding(ctx context.Context, q database.Querier, provider, currency string) (FundingSnapshot, bool, error) {
	var available, fee *int64
	var verifiedAt *time.Time
	var cur, source string
	err := q.QueryRow(ctx, `SELECT available_kobo, fee_kobo, currency, verified_at, source
		FROM provider_funding_snapshots WHERE provider = $1 AND currency = $2
		ORDER BY created_at DESC LIMIT 1`, provider, currency).
		Scan(&available, &fee, &cur, &verifiedAt, &source)
	if err != nil {
		if isNoRows(err) {
			return FundingSnapshot{}, false, nil
		}
		return FundingSnapshot{}, false, database.MapError(err)
	}
	snap := FundingSnapshot{Known: available != nil, Currency: cur, VerifiedAt: verifiedAt,
		ProviderVerified: source == "provider_api"}
	if available != nil {
		snap.AvailableKobo = *available
	}
	if fee != nil {
		snap.FeeKobo = *fee
	}
	return snap, true, nil
}

// UpsertFundingSnapshot records an operator-entered balance observation.
// The source is always recorded as operator_manual so such balances can
// never be mistaken for provider-retrieved balances.
func (r *Repository) UpsertFundingSnapshot(ctx context.Context, q database.Querier, provider, currency string, availableKobo, feeKobo int64, actor string) error {
	_, err := q.Exec(ctx, `INSERT INTO provider_funding_snapshots
		(provider, currency, available_kobo, fee_kobo, status, verified_at, source)
		VALUES ($1,$2,$3,$4,'verified', now(), 'operator_manual:' || $5)`, provider, currency, availableKobo, feeKobo, actor)
	return database.MapError(err)
}

// RecordProviderFundingSnapshot persists a balance retrieved from the
// provider's documented API (source=provider_api) — the only kind that
// can authorize automatic failover.
func (r *Repository) RecordProviderFundingSnapshot(ctx context.Context, q database.Querier, provider, currency string, availableKobo, feeKobo int64, verifiedAt time.Time) error {
	_, err := q.Exec(ctx, `INSERT INTO provider_funding_snapshots
		(provider, currency, available_kobo, fee_kobo, status, verified_at, source)
		VALUES ($1,$2,$3,$4,'verified',$5,'provider_api')`, provider, currency, availableKobo, feeKobo, verifiedAt)
	return database.MapError(err)
}

// ReservedTotal sums active funding reservations for a provider+currency.
func (r *Repository) ReservedTotal(ctx context.Context, q database.Querier, provider, currency string) (int64, error) {
	return r.ReservedTotalSince(ctx, q, provider, currency, nil)
}

// ReservedTotalSince sums allocations against a balance snapshot taken at
// `since`: active reservations, plus consumed reservations created at or
// after the snapshot time (money the provider has taken since that
// observation and which a stale snapshot therefore still counts).
// Released reservations never count (provider returned the funds, or no
// submission occurred). A nil since counts active only.
func (r *Repository) ReservedTotalSince(ctx context.Context, q database.Querier, provider, currency string, since *time.Time) (int64, error) {
	var total int64
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo + fee_kobo),0)
		FROM provider_funding_reservations
		WHERE provider = $1 AND currency = $2
		  AND (status = 'active' OR (status = 'consumed' AND $3::timestamptz IS NOT NULL AND created_at >= $3))`,
		provider, currency, since).Scan(&total)
	return total, database.MapError(err)
}

// InsertReservation allocations provider funds for one attempt. The partial
// unique index on active attempt_id plus the caller's transaction lock on
// the intent prevent double allocation to the same attempt.
func (r *Repository) InsertReservation(ctx context.Context, q database.Querier, provider string, intentID, attemptID uuid.UUID, amountKobo, feeKobo int64, currency string) error {
	_, err := q.Exec(ctx, `INSERT INTO provider_funding_reservations
		(provider, intent_id, attempt_id, amount_kobo, fee_kobo, currency, status)
		VALUES ($1,$2,$3,$4,$5,$6,'active')`, provider, intentID, attemptID, amountKobo, feeKobo, currency)
	return database.MapError(err)
}

// SetReservationStatusByAttempt releases/consumes a reservation on a
// terminal attempt transition.
func (r *Repository) SetReservationStatusByAttempt(ctx context.Context, q database.Querier, attemptID uuid.UUID, status string) error {
	_, err := q.Exec(ctx, `UPDATE provider_funding_reservations
		SET status = $2, released_at = CASE WHEN $2 = 'active' THEN released_at ELSE now() END
		WHERE attempt_id = $1 AND status = 'active'`, attemptID, status)
	return database.MapError(err)
}

// BeneficiaryMapping records a provider-specific beneficiary verification.
type BeneficiaryMapping struct {
	BeneficiaryID uuid.UUID `json:"beneficiary_id"`
	Provider      string    `json:"provider"`
	BankCode      string    `json:"bank_code"`
	Verified      bool      `json:"verified"`
}

// GetBeneficiaryMapping returns the mapping for a beneficiary+provider.
func (r *Repository) GetBeneficiaryMapping(ctx context.Context, q database.Querier, beneficiaryID uuid.UUID, provider string) (BeneficiaryMapping, bool, error) {
	var m BeneficiaryMapping
	err := q.QueryRow(ctx, `SELECT beneficiary_id, provider, bank_code, status = 'verified'
		FROM beneficiary_provider_mappings WHERE beneficiary_id = $1 AND provider = $2`,
		beneficiaryID, provider).Scan(&m.BeneficiaryID, &m.Provider, &m.BankCode, &m.Verified)
	if err != nil {
		if isNoRows(err) {
			return m, false, nil
		}
		return m, false, database.MapError(err)
	}
	return m, true, nil
}

// ListVerifiedBankProviders returns providers with a verified mapping for
// the beneficiary's bank code - the authoritative bank compatibility input.
func (r *Repository) ListVerifiedBankProviders(ctx context.Context, q database.Querier, beneficiaryID uuid.UUID, bankCode string) (map[string]bool, error) {
	rows, err := q.Query(ctx, `SELECT provider FROM beneficiary_provider_mappings
		WHERE beneficiary_id = $1 AND bank_code = $2 AND status = 'verified'`, beneficiaryID, bankCode)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, database.MapError(err)
		}
		out[p] = true
	}
	return out, database.MapError(rows.Err())
}

// UpsertBeneficiaryMapping records a provider-specific verification with
// provenance: verificationMethod describes how the mapping was established
// and verifiedAt is set only for status='verified' (nil otherwise, cleared
// on invalidation). An unverified mapping never authorizes a payout; the
// routing engine requires status='verified' for the beneficiary's bank.
func (r *Repository) UpsertBeneficiaryMapping(ctx context.Context, q database.Querier, beneficiaryID uuid.UUID, provider, bankCode, status, verificationMethod string, verifiedAt *time.Time) error {
	_, err := q.Exec(ctx, `INSERT INTO beneficiary_provider_mappings
		(beneficiary_id, provider, bank_code, status, verification_method, verified_at) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (beneficiary_id, provider) DO UPDATE SET bank_code = EXCLUDED.bank_code,
			status = EXCLUDED.status, verification_method = EXCLUDED.verification_method,
			verified_at = EXCLUDED.verified_at, updated_at = now()`, beneficiaryID, provider, bankCode, status, verificationMethod, verifiedAt)
	return database.MapError(err)
}

// VerificationEvidence is one immutable, scoped provider verification
// record (F4). Authentication evidence never authorizes disbursements:
// routing requires result='passed' for capability='transfer_initiation'
// in the provider's actual environment, evidence_ref and method set, and
// not expired. The latest record for a scope wins (a failed record or an
// expired passed record blocks).
type VerificationEvidence struct {
	Provider    string
	Environment string // "sandbox" | "production"
	Capability  string // e.g. gateway.CapTransferInitiation
	Method      string
	Result      string // "passed" | "failed"
	EvidenceRef string
	VerifiedAt  time.Time
	ExpiresAt   *time.Time
	Actor       string
}

// RecordVerificationEvidence appends an immutable evidence record.
func (r *Repository) RecordVerificationEvidence(ctx context.Context, q database.Querier, ev VerificationEvidence) error {
	_, err := q.Exec(ctx, `INSERT INTO provider_verification_evidence
		(provider, environment, capability, method, result, evidence_ref, verified_at, expires_at, actor)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		ev.Provider, ev.Environment, ev.Capability, ev.Method, ev.Result, ev.EvidenceRef, ev.VerifiedAt, ev.ExpiresAt, ev.Actor)
	return database.MapError(err)
}

// LatestVerification returns the newest evidence record for a scope.
func (r *Repository) LatestVerification(ctx context.Context, q database.Querier, provider, environment, capability string) (*VerificationEvidence, bool, error) {
	var ev VerificationEvidence
	err := q.QueryRow(ctx, `SELECT provider, environment, capability, method, result, evidence_ref, verified_at, expires_at, actor
		FROM provider_verification_evidence
		WHERE provider = $1 AND environment = $2 AND capability = $3
		ORDER BY verified_at DESC, created_at DESC LIMIT 1`, provider, environment, capability).
		Scan(&ev.Provider, &ev.Environment, &ev.Capability, &ev.Method, &ev.Result, &ev.EvidenceRef, &ev.VerifiedAt, &ev.ExpiresAt, &ev.Actor)
	if err != nil {
		if isNoRows(err) {
			return nil, false, nil
		}
		return nil, false, database.MapError(err)
	}
	return &ev, true, nil
}

// HasValidVerification reports whether the LATEST evidence for the scope is
// a passed, unexpired record with method and evidence reference present.
// Boolean config flags and provider_routing_status.verified never satisfy
// this check.
func (r *Repository) HasValidVerification(ctx context.Context, q database.Querier, provider, environment, capability string, now time.Time) (bool, error) {
	ev, ok, err := r.LatestVerification(ctx, q, provider, environment, capability)
	if err != nil || !ok {
		return false, err
	}
	if ev.Result != "passed" || ev.Method == "" || ev.EvidenceRef == "" {
		return false, nil
	}
	if ev.ExpiresAt != nil && !ev.ExpiresAt.After(now) {
		return false, nil
	}
	return true, nil
}

// VerifiedForTransfer derives descriptor.Verified for transfer initiation:
// valid evidence in the provider's actual environment only. A sandbox
// record never satisfies production and vice versa.
func (r *Repository) VerifiedForTransfer(ctx context.Context, q database.Querier, provider string, isSandbox bool, now time.Time) (bool, error) {
	env := "production"
	if isSandbox {
		env = "sandbox"
	}
	return r.HasValidVerification(ctx, q, provider, env, string(gateway.CapTransferInitiation), now)
}

func isNoRows(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}
