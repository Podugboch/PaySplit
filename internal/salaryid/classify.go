package salaryid

import (
	"context"
	"errors"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// JobClassifySalaryDeposit is the bounded enrichment/classification job
// enqueued atomically with every new deposit credit (Phase 10C.2). It
// only classifies; it never distributes (distribution gating is 10C.3).
const JobClassifySalaryDeposit = "classify_salary_deposit"

// JobProcessSalaryDepositTrigger is the payout domain's deposit-processing
// job type (payout.JobProcessSalaryDeposit). Duplicated as a literal here
// because payout imports salaryid (an import cycle would result); the
// string value must stay in sync with payout's constant.
const JobProcessSalaryDepositTrigger = "process_salary_deposit"

// DepositView is the API-safe classification view of a salary deposit.
// Sender fingerprints are deliberately never exposed.
type DepositView struct {
	ID                   uuid.UUID  `json:"id"`
	UserID               uuid.UUID  `json:"user_id"`
	AmountKobo           int64      `json:"amount_kobo"`
	Provider             string     `json:"provider"`
	ProviderReference    string     `json:"provider_reference"`
	Status               string     `json:"status"`
	ClassificationStatus string     `json:"classification_status"`
	SenderName           string     `json:"sender_name,omitempty"`
	SenderBank           string     `json:"sender_bank,omitempty"`
	SenderAccountLast4   string     `json:"sender_account_last4,omitempty"`
	Narration            string     `json:"narration,omitempty"`
	IdentifiedKobo       int64      `json:"identified_kobo"`
	ConsumedKobo         int64      `json:"consumed_kobo"`
	PayrollSourceID      *uuid.UUID `json:"payroll_source_id,omitempty"`
	ClassificationReason string     `json:"classification_reason,omitempty"`
}

const depositViewCols = `id, user_id, amount_kobo, provider, provider_reference,
	status, classification_status, COALESCE(sender_name,''), COALESCE(sender_bank,''),
	COALESCE(sender_account_last4,''), COALESCE(narration,''),
	identified_kobo, consumed_kobo, payroll_source_id, COALESCE(classification_reason,'')`

func scanDepositView(row pgx.Row) (*DepositView, error) {
	var v DepositView
	err := row.Scan(&v.ID, &v.UserID, &v.AmountKobo, &v.Provider, &v.ProviderReference,
		&v.Status, &v.ClassificationStatus, &v.SenderName, &v.SenderBank,
		&v.SenderAccountLast4, &v.Narration, &v.IdentifiedKobo, &v.ConsumedKobo,
		&v.PayrollSourceID, &v.ClassificationReason)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// GetDeposit loads one deposit enforcing ownership (foreign deposits
// read as not found — existence is never leaked).
func (s *Service) GetDeposit(ctx context.Context, q database.Querier, userID, depositID uuid.UUID) (*DepositView, error) {
	v, err := scanDepositView(q.QueryRow(ctx,
		`SELECT `+depositViewCols+` FROM salary_deposits WHERE id = $1 AND user_id = $2`,
		depositID, userID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDepositNotFound
		}
		return nil, database.MapError(err)
	}
	return v, nil
}

// ListDeposits returns the user's deposits, newest first, optionally
// filtered by classification status.
func (s *Service) ListDeposits(ctx context.Context, q database.Querier, userID uuid.UUID, classificationStatus string, limit, offset int) ([]DepositView, error) {
	query := `SELECT ` + depositViewCols + ` FROM salary_deposits WHERE user_id = $1`
	args := []any{userID}
	if classificationStatus != "" {
		query += ` AND classification_status = $2`
		args = append(args, classificationStatus)
	}
	query += ` ORDER BY created_at DESC LIMIT $` + itoa(len(args)+1) + ` OFFSET $` + itoa(len(args)+2)
	args = append(args, limit, offset)
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := []DepositView{}
	for rows.Next() {
		v, err := scanDepositView(rows)
		if err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, *v)
	}
	return out, database.MapError(rows.Err())
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// ListPayrollSources returns all of the user's payroll sources.
func (s *Service) ListPayrollSources(ctx context.Context, q database.Querier, userID uuid.UUID) ([]PayrollSource, error) {
	rows, err := q.Query(ctx, `SELECT id, user_id, provider, sender_fingerprint, sender_fingerprints, sender_bank,
		display_name, narration_pattern, amount_min_kobo, amount_max_kobo, is_active
		FROM payroll_sources WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := []PayrollSource{}
	for rows.Next() {
		var src PayrollSource
		if err := rows.Scan(&src.ID, &src.UserID, &src.Provider, &src.Fingerprint, &src.Fingerprints, &src.SenderBank,
			&src.DisplayName, &src.NarrationPattern, &src.AmountMinKobo, &src.AmountMaxKobo, &src.IsActive); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, src)
	}
	return out, database.MapError(rows.Err())
}

// DeactivatePayrollSource soft-deletes a payroll source (ownership-scoped).
func (s *Service) DeactivatePayrollSource(ctx context.Context, tx pgx.Tx, userID, id uuid.UUID) error {
	tag, err := tx.Exec(ctx, `UPDATE payroll_sources SET is_active = false, updated_at = now()
		WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrPayrollSourceNotFound
	}
	return nil
}

// UpdatePayrollSourceInput carries optional PATCH fields (nil = unchanged).
type UpdatePayrollSourceInput struct {
	DisplayName      *string
	NarrationPattern *string
	SenderBank       *string
	AmountMinKobo    *int64
	AmountMaxKobo    *int64
	IsActive         *bool
}

// UpdatePayrollSource applies a partial update, ownership-scoped.
func (s *Service) UpdatePayrollSource(ctx context.Context, tx pgx.Tx, userID, id uuid.UUID, in UpdatePayrollSourceInput) (*PayrollSource, error) {
	cur, err := s.GetPayrollSource(ctx, tx, userID, id)
	if err != nil {
		return nil, err
	}
	if in.DisplayName != nil {
		cur.DisplayName = *in.DisplayName
	}
	if in.NarrationPattern != nil {
		cur.NarrationPattern = *in.NarrationPattern
	}
	if in.SenderBank != nil {
		cur.SenderBank = *in.SenderBank
	}
	if in.AmountMinKobo != nil {
		cur.AmountMinKobo = in.AmountMinKobo
	}
	if in.AmountMaxKobo != nil {
		cur.AmountMaxKobo = in.AmountMaxKobo
	}
	if in.IsActive != nil {
		cur.IsActive = *in.IsActive
	}
	if cur.AmountMinKobo != nil && cur.AmountMaxKobo != nil && *cur.AmountMinKobo > *cur.AmountMaxKobo {
		return nil, ErrInvalidAmount
	}
	// B17: (re)activation must not resurrect a duplicate of another active
	// source for the same sender identity. Checked transactionally under
	// the per-user lock, excluding this source itself. Fingerprints are
	// immutable here, so only an explicit is_active=true needs the check.
	if in.IsActive != nil && *in.IsActive {
		if err := lockUserRow(ctx, tx, userID); err != nil {
			return nil, err
		}
		candidates := dedupeFingerprints(cur.Fingerprint, cur.Fingerprints)
		overlap, oerr := s.activePayrollSourceOverlap(ctx, tx, userID, cur.Provider, candidates, &id)
		if oerr != nil {
			return nil, oerr
		}
		if overlap {
			return nil, ErrConflict
		}
	}
	_, err = tx.Exec(ctx, `UPDATE payroll_sources SET display_name = $3, narration_pattern = $4,
		sender_bank = $5, amount_min_kobo = $6, amount_max_kobo = $7, is_active = $8, updated_at = now()
		WHERE id = $1 AND user_id = $2`,
		id, userID, cur.DisplayName, cur.NarrationPattern, cur.SenderBank,
		cur.AmountMinKobo, cur.AmountMaxKobo, cur.IsActive)
	if err != nil {
		return nil, database.MapError(err)
	}
	return cur, nil
}

func (s *Service) userTier(ctx context.Context, q database.Querier, userID uuid.UUID) (int, error) {
	var tier int
	err := q.QueryRow(ctx, `SELECT kyc_tier FROM users WHERE id = $1`, userID).Scan(&tier)
	if err != nil {
		return 0, database.MapError(err)
	}
	return tier, nil
}

// EnrichAndClassify is the bounded enrichment job body: fetch the
// verified transaction (provider resilience controls apply at the
// adapter layer; job retries are bounded by the worker) and snapshot
// its sender evidence for a later owner decision. Missing evidence or
// provider failure (returned for job retry) leaves the deposit
// unconfirmed — fail closed. It never distributes funds.
//
// TIER-A AUDIT (Phase 10C.3 prerequisite): neither Paystack narration
// nor Monnify paymentDescription is authenticated payroll-purpose
// evidence — both are sender-typed free text relayed in a
// provider-attested record. Trusted sender + matching narration/amount
// therefore NEVER auto-classifies here (automatic classification is
// disabled for both providers). Eligibility requires explicit
// deposit-specific owner confirmation (ConfirmSalary). Mock-provider
// narration in tests remains test-only fixture data.
// EnrichAndClassify returns the verified record it fetched (nil when no
// fetch happened or evidence was unusable) so callers can run the
// conservative reversal detector on authoritative evidence.
func (s *Service) EnrichAndClassify(ctx context.Context, depositID uuid.UUID, txn gateway.TransactionService) (*gateway.DepositRecord, error) {
	if s.db == nil {
		return nil, ErrInsufficientEvidence
	}
	var userID uuid.UUID
	var provider, reference, classification string
	var amount int64
	err := s.db.Pool.QueryRow(ctx, `SELECT user_id, provider, provider_reference,
		classification_status, amount_kobo FROM salary_deposits WHERE id = $1`, depositID).
		Scan(&userID, &provider, &reference, &classification, &amount)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil // deposit gone; nothing to classify
		}
		return nil, database.MapError(err)
	}
	switch classification {
	case ClassSalaryEligible, ClassNonSalary, ClassHeldReversed:
		return nil, nil // already decided
	}
	if txn == nil {
		return nil, nil // no verifier configured: stays unconfirmed
	}
	v, err := txn.VerifyTransaction(ctx, reference)
	if err != nil {
		// Bounded enrichment (decision 9): retry only transient provider
		// conditions (ambiguous/timeout/unavailable/rate-limited/circuit).
		// Terminal answers (e.g. transaction not found) leave the deposit
		// unconfirmed permanently-for-now — fail closed, no job churn.
		var pe *gateway.ProviderError
		if errors.As(err, &pe) && !pe.Ambiguous() && pe.Kind != gateway.ErrCircuitOpen && !pe.PreSubmission {
			return nil, nil
		}
		return nil, err
	}
	if v == nil || v.Reference != reference || v.AmountKobo != amount {
		// Mismatched/non-success evidence: fail closed here; the caller
		// still receives the record for reversal detection below.
		if v != nil && v.Reference == reference && v.AmountKobo == amount {
			return v, nil
		}
		return nil, nil
	}
	snap := EvidenceSnapshot{
		Provider:            provider,
		SenderName:          v.SenderName,
		SenderBank:          v.SenderBank,
		SenderAccountNumber: v.SenderBankAccountNumber,
		Narration:           v.Narration,
	}
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Snapshot only. No automatic allocation: narration/sender/amount
		// evidence never qualifies a deposit as salary by itself
		// (see Tier-A audit above). The deposit stays awaiting owner
		// confirmation with its evidence preserved for that decision.
		if err := s.RecordEvidenceSnapshot(ctx, tx, userID, depositID, snap, "system:enrichment"); err != nil {
			if errors.Is(err, ErrInvalidTransition) {
				return nil // decided concurrently; fine
			}
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// ConfirmOptions controls owner confirmation of one deposit.
type ConfirmOptions struct {
	CreatePayrollSource bool
	DisplayName         string
	NarrationPattern    string
	SenderBank          string
}

// ConfirmSalary is the deposit-specific owner confirmation (Route B).
// It classifies only — it never initiates payouts or distributions.
// Historical guard: a deposit that was already distributed (a split
// execution exists) and was never classified cannot be confirmed after
// the fact; already-eligible deposits are an idempotent no-op.
func (s *Service) ConfirmSalary(ctx context.Context, tx pgx.Tx, userID, depositID uuid.UUID, opts ConfirmOptions) error {
	d, err := s.lockDeposit(ctx, tx, depositID)
	if err != nil {
		return err
	}
	if d.UserID != userID {
		return ErrOwnership
	}
	if d.Status == ClassSalaryEligible {
		return nil
	}
	if d.Status == ClassHeldReversed {
		return ErrInvalidTransition
	}
	tier, err := s.userTier(ctx, tx, userID)
	if err != nil {
		return err
	}
	if tier < 2 {
		return ErrTierInsufficient
	}
	var fp, bank, senderName string
	var fpForms []string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(sender_fingerprint,''), COALESCE(sender_bank,''),
		COALESCE(sender_name,''), sender_fingerprints FROM salary_deposits WHERE id = $1`, depositID).
		Scan(&fp, &bank, &senderName, &fpForms); err != nil {
		return database.MapError(err)
	}
	var sourceID *uuid.UUID
	if opts.CreatePayrollSource {
		if fp == "" {
			return ErrInsufficientEvidence
		}
		bankVal := opts.SenderBank
		if bankVal == "" {
			bankVal = bank
		}
		nameVal := opts.DisplayName
		if nameVal == "" {
			nameVal = senderName
		}
		// B17: carry the deposit's full fingerprint-form set (snapshotted
		// while the raw account was available) so CreatePayrollSource can
		// reject a cross-version duplicate transactionally.
		src := &PayrollSource{UserID: userID, Provider: d.Provider, Fingerprint: fp,
			Fingerprints: dedupeFingerprints(fp, fpForms),
			SenderBank:   bankVal, DisplayName: nameVal, NarrationPattern: opts.NarrationPattern}
		if err := s.CreatePayrollSource(ctx, tx, src); err != nil {
			return err
		}
		sourceID = &src.ID
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM split_executions
		WHERE salary_deposit_id = $1)`, depositID).Scan(&exists); err != nil {
		return database.MapError(err)
	}
	if exists {
		return ErrInvalidTransition
	}
	// Phase 16 hardening (§D): salary-provenance confirmation does NOT
	// clear a deposit-velocity distribution hold. The restriction is
	// independent of provenance: only an approved independent risk
	// review (record_risk_review path) clears `risk_hold`. Allocation
	// to identified proceeds (provenance truth); distribution gates
	// on risk_hold separately.
	return s.AllocateToIdentified(ctx, tx, userID, depositID, sourceID,
		"user:"+userID.String(), "owner_confirmation", "confirm:"+depositID.String())
}

// ConfirmNonSalary is the owner decision that a deposit is not salary.
// It never moves money and never initiates payouts.
func (s *Service) ConfirmNonSalary(ctx context.Context, tx pgx.Tx, userID, depositID uuid.UUID) error {
	return s.MarkNonSalary(ctx, tx, userID, depositID, "user:"+userID.String(), "owner_confirmation")
}

// ManualSelection optionally scopes a manual distribution to one deposit
// or one payroll profile (Phase 10C.4, decision 2). Both nil = general
// wallet execution (unconfirmed first, then identified).
type ManualSelection struct {
	DepositID       *uuid.UUID
	PayrollSourceID *uuid.UUID
}
