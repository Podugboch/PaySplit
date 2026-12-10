package payout

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists salary deposits and payouts.
type Repository struct{}

// NewRepository returns a payout repository.
func NewRepository() *Repository { return &Repository{} }

// CreateDeposit inserts a deposit unless the provider reference was already
// seen. It reports whether a new row was created.
func (r *Repository) CreateDeposit(ctx context.Context, q database.Querier, d *SalaryDeposit, raw json.RawMessage) (bool, error) {
	// Phase 12: raw_event stores only the redacted projection; typed
	// columns + re-verification carry the financial evidence.
	if len(raw) > 0 {
		raw = json.RawMessage(dataprotection.RedactJSON(raw))
	}
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO salary_deposits
		(user_id, amount_kobo, provider, provider_reference, status, classification_status, paid_at, raw_event)
		VALUES ($1, $2, $3, $4, 'received', 'pending_evidence', $5, $6)
		ON CONFLICT (provider, provider_reference) DO NOTHING
		RETURNING id, created_at`,
		d.UserID, d.AmountKobo, d.Provider, d.ProviderReference, d.PaidAt, raw).Scan(&id, &d.CreatedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			return false, nil
		}
		return false, database.MapError(err)
	}
	d.ID, d.Status = id, "received"
	return true, nil
}

// PurgeExpiredRawEvents wipes redacted-projection raw_event copies past
// retention for deposits no longer awaiting evidence. Typed evidence,
// provenance, and classification history are untouched.
func (r *Repository) PurgeExpiredRawEvents(ctx context.Context, q database.Querier, olderThan time.Time) (int64, error) {
	tag, err := q.Exec(ctx, `UPDATE salary_deposits SET raw_event = NULL
		WHERE raw_event IS NOT NULL AND created_at < $1
		  AND classification_status <> 'pending_evidence'`, olderThan)
	if err != nil {
		return 0, database.MapError(err)
	}
	return tag.RowsAffected(), nil
}

// GetDepositForUpdate locks a deposit for processing.
func (r *Repository) GetDepositForUpdate(ctx context.Context, q database.Querier, id uuid.UUID) (*SalaryDeposit, error) {
	var d SalaryDeposit
	err := q.QueryRow(ctx, `SELECT id, user_id, amount_kobo, provider, provider_reference, status, paid_at, created_at, classification_status, risk_hold, source_webhook_event_id
		FROM salary_deposits WHERE id = $1 FOR UPDATE`, id).
		Scan(&d.ID, &d.UserID, &d.AmountKobo, &d.Provider, &d.ProviderReference, &d.Status, &d.PaidAt, &d.CreatedAt, &d.ClassificationStatus, &d.RiskHold, &d.SourceWebhookEventID)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &d, nil
}

// ExecutionExistsForDeposit reports whether a split execution already
// exists for the deposit (distribution already happened).
func (r *Repository) ExecutionExistsForDeposit(ctx context.Context, q database.Querier, depositID uuid.UUID) (bool, error) {
	var exists bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM split_executions WHERE salary_deposit_id = $1)`, depositID).Scan(&exists)
	return exists, database.MapError(err)
}

// SumPayoutsForExecution sums payout amounts created for an execution
// (the portion of a split actually reserved via DebitForPayout).
func (r *Repository) SumPayoutsForExecution(ctx context.Context, q database.Querier, executionID uuid.UUID) (int64, error) {
	var sum int64
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM payouts WHERE execution_id = $1`, executionID).Scan(&sum)
	return sum, database.MapError(err)
}

// SetDepositStatus updates a deposit's processing state.
func (r *Repository) SetDepositStatus(ctx context.Context, q database.Querier, id uuid.UUID, status string) error {
	_, err := q.Exec(ctx, `UPDATE salary_deposits SET status = $2, updated_at = now() WHERE id = $1`, id, status)
	return database.MapError(err)
}

const payoutColumns = `id, user_id, execution_id, allocation_id, beneficiary_id, amount_kobo,
	reference, provider, recipient_code, beneficiary_version, destination_digest, status, transfer_code, provider_reference,
	attempts, last_error, created_at, updated_at, processed_at`

func scanPayout(row pgx.Row) (*Payout, error) {
	var p Payout
	err := row.Scan(&p.ID, &p.UserID, &p.ExecutionID, &p.AllocationID, &p.BeneficiaryID, &p.AmountKobo,
		&p.Reference, &p.Provider, &p.RecipientCode, &p.BeneficiaryVersion, &p.DestinationDigest, &p.Status, &p.TransferCode, &p.ProviderReference,
		&p.Attempts, &p.LastError, &p.CreatedAt, &p.UpdatedAt, &p.ProcessedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &p, nil
}

// CreatePayout inserts a payout.
func (r *Repository) CreatePayout(ctx context.Context, q database.Querier, p *Payout) error {
	err := q.QueryRow(ctx, `INSERT INTO payouts
		(user_id, execution_id, allocation_id, beneficiary_id, amount_kobo, reference, provider, recipient_code, beneficiary_version, destination_digest, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id, attempts, created_at, updated_at`,
		p.UserID, p.ExecutionID, p.AllocationID, p.BeneficiaryID, p.AmountKobo, p.Reference,
		p.Provider, p.RecipientCode, p.BeneficiaryVersion, p.DestinationDigest, p.Status).
		Scan(&p.ID, &p.Attempts, &p.CreatedAt, &p.UpdatedAt)
	return database.MapError(err)
}

// GetForUser loads a payout enforcing ownership.
func (r *Repository) GetForUser(ctx context.Context, q database.Querier, id, userID uuid.UUID) (*Payout, error) {
	return scanPayout(q.QueryRow(ctx, `SELECT `+payoutColumns+` FROM payouts WHERE id = $1 AND user_id = $2`, id, userID))
}

// GetForUpdate locks a payout.
func (r *Repository) GetForUpdate(ctx context.Context, q database.Querier, id uuid.UUID) (*Payout, error) {
	return scanPayout(q.QueryRow(ctx, `SELECT `+payoutColumns+` FROM payouts WHERE id = $1 FOR UPDATE`, id))
}

// GetByReference loads a payout by its unique provider reference.
func (r *Repository) GetByReference(ctx context.Context, q database.Querier, reference string) (*Payout, error) {
	return scanPayout(q.QueryRow(ctx, `SELECT `+payoutColumns+` FROM payouts WHERE reference = $1`, reference))
}

// ListForUser returns a user's payouts.
func (r *Repository) ListForUser(ctx context.Context, q database.Querier, userID uuid.UUID, limit, offset int) ([]Payout, error) {
	rows, err := q.Query(ctx, `SELECT `+payoutColumns+` FROM payouts
		WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`, userID, limit, offset)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Payout, 0)
	for rows.Next() {
		p, err := scanPayout(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, database.MapError(rows.Err())
}

// SetStatus updates a payout's provider state.
func (r *Repository) SetStatus(ctx context.Context, q database.Querier, id uuid.UUID, status string,
	transferCode, providerRef, lastErr *string) error {
	_, err := q.Exec(ctx, `UPDATE payouts SET status = $2, transfer_code = COALESCE($3, transfer_code),
		provider_reference = COALESCE($4, provider_reference), last_error = $5,
		processed_at = CASE WHEN $2 IN ('success','failed','reversed') THEN now() ELSE processed_at END,
		updated_at = now() WHERE id = $1`, id, status, transferCode, providerRef, lastErr)
	return database.MapError(err)
}

// MarkProcessing claims a pending payout.
func (r *Repository) MarkProcessing(ctx context.Context, q database.Querier, id uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE payouts SET status = 'processing', attempts = attempts + 1, updated_at = now()
		WHERE id = $1 AND status = 'pending'`, id)
	return database.MapError(err)
}

// SumForUserSince totals live payouts for daily KYC limits.
func (r *Repository) SumForUserSince(ctx context.Context, q database.Querier, userID uuid.UUID, since time.Time) (int64, error) {
	var total int64
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo), 0) FROM payouts
		WHERE user_id = $1 AND created_at >= $2 AND status IN ('pending','processing','success')`,
		userID, since).Scan(&total)
	return total, database.MapError(err)
}

// ListProcessing returns payouts needing provider reconciliation.
func (r *Repository) ListProcessing(ctx context.Context, q database.Querier, olderThan time.Time, limit int) ([]Payout, error) {
	rows, err := q.Query(ctx, `SELECT `+payoutColumns+` FROM payouts
		WHERE status = 'processing' AND updated_at < $1 ORDER BY updated_at LIMIT $2`, olderThan, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Payout, 0)
	for rows.Next() {
		p, err := scanPayout(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, database.MapError(rows.Err())
}

// CountByStatus is used by health/reporting.
func (r *Repository) CountByStatus(ctx context.Context, q database.Querier, status string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT COUNT(*) FROM payouts WHERE status = $1`, status).Scan(&n)
	return n, database.MapError(err)
}

// GetByID loads a payout by primary key.
func (r *Repository) GetByID(ctx context.Context, q database.Querier, id uuid.UUID) (*Payout, error) {
	return scanPayout(q.QueryRow(ctx, `SELECT `+payoutColumns+` FROM payouts WHERE id = $1`, id))
}

// ListProcessingWithoutIntent returns legacy processing payouts that predate
// the payment intent model so reconciliation can adopt them lazily.
func (r *Repository) ListProcessingWithoutIntent(ctx context.Context, q database.Querier, olderThan time.Time, limit int) ([]Payout, error) {
	rows, err := q.Query(ctx, `SELECT `+payoutColumns+` FROM payouts
		WHERE status = 'processing' AND intent_id IS NULL AND updated_at < $1
		ORDER BY updated_at LIMIT $2`, olderThan, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Payout, 0)
	for rows.Next() {
		p, err := scanPayout(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, database.MapError(rows.Err())
}

// ListFailedForAudit returns failed payouts for the read-only ambiguity audit.
// It never mutates financial records.
func (r *Repository) ListFailedForAudit(ctx context.Context, q database.Querier, limit int) ([]Payout, error) {
	rows, err := q.Query(ctx, `SELECT `+payoutColumns+` FROM payouts
		WHERE status = 'failed' ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Payout, 0)
	for rows.Next() {
		p, err := scanPayout(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, database.MapError(rows.Err())
}

const intentColumns = `id, user_id, payout_id, kind, state, amount_kobo, provider,
	provider_reference, current_attempt_id, last_error, created_at, updated_at, resolved_at`

func scanIntent(row pgx.Row) (*PaymentIntent, error) {
	var i PaymentIntent
	err := row.Scan(&i.ID, &i.UserID, &i.PayoutID, &i.Kind, &i.State, &i.AmountKobo,
		&i.Provider, &i.ProviderReference, &i.CurrentAttemptID, &i.LastError,
		&i.CreatedAt, &i.UpdatedAt, &i.ResolvedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &i, nil
}

// EnsureIntentForPayout inserts the intent for a payout if missing. It is safe
// to call concurrently; the unique payout_id makes it idempotent.
func (r *Repository) EnsureIntentForPayout(ctx context.Context, q database.Querier, p *Payout) (*PaymentIntent, error) {
	_, err := q.Exec(ctx, `INSERT INTO payment_intents (user_id, payout_id, kind, state, amount_kobo)
		VALUES ($1, $2, 'payout', 'created', $3)
		ON CONFLICT (payout_id) DO NOTHING`, p.UserID, p.ID, p.AmountKobo)
	if err != nil {
		return nil, database.MapError(err)
	}
	return r.GetIntentByPayout(ctx, q, p.ID)
}

// GetIntentByPayout loads a payout's intent.
func (r *Repository) GetIntentByPayout(ctx context.Context, q database.Querier, payoutID uuid.UUID) (*PaymentIntent, error) {
	return scanIntent(q.QueryRow(ctx, `SELECT `+intentColumns+` FROM payment_intents WHERE payout_id = $1`, payoutID))
}

// GetIntentByPayoutForUpdate locks a payout's intent.
func (r *Repository) GetIntentByPayoutForUpdate(ctx context.Context, q database.Querier, payoutID uuid.UUID) (*PaymentIntent, error) {
	return scanIntent(q.QueryRow(ctx, `SELECT `+intentColumns+` FROM payment_intents WHERE payout_id = $1 FOR UPDATE`, payoutID))
}

// GetIntentForUpdate locks an intent.
func (r *Repository) GetIntentForUpdate(ctx context.Context, q database.Querier, id uuid.UUID) (*PaymentIntent, error) {
	return scanIntent(q.QueryRow(ctx, `SELECT `+intentColumns+` FROM payment_intents WHERE id = $1 FOR UPDATE`, id))
}

// GetIntent loads an intent without locking.
func (r *Repository) GetIntent(ctx context.Context, q database.Querier, id uuid.UUID) (*PaymentIntent, error) {
	return scanIntent(q.QueryRow(ctx, `SELECT `+intentColumns+` FROM payment_intents WHERE id = $1`, id))
}

// GetIntentByAttemptReference resolves any attempt reference (including past
// retry attempts) to its intent.
func (r *Repository) GetIntentByAttemptReference(ctx context.Context, q database.Querier, provider, reference string) (*PaymentIntent, error) {
	return scanIntent(q.QueryRow(ctx, `SELECT i.id, i.user_id, i.payout_id, i.kind, i.state, i.amount_kobo,
			i.provider, i.provider_reference, i.current_attempt_id, i.last_error, i.created_at, i.updated_at, i.resolved_at
		FROM payment_attempts a JOIN payment_intents i ON i.id = a.intent_id
		WHERE a.provider = $1 AND a.provider_reference = $2
		ORDER BY a.attempt_no DESC LIMIT 1`, provider, reference))
}

// GetIntentByProviderReference resolves a provider reference to its intent.
func (r *Repository) GetIntentByProviderReference(ctx context.Context, q database.Querier, provider, reference string) (*PaymentIntent, error) {
	return scanIntent(q.QueryRow(ctx, `SELECT `+intentColumns+` FROM payment_intents
		WHERE provider = $1 AND provider_reference = $2`, provider, reference))
}

// NextAttemptNo returns the next attempt number for an intent.
func (r *Repository) NextAttemptNo(ctx context.Context, q database.Querier, intentID uuid.UUID) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT COALESCE(MAX(attempt_no), 0) + 1 FROM payment_attempts WHERE intent_id = $1`, intentID).Scan(&n)
	return n, database.MapError(err)
}

// CreateAttempt records a provider submission before the network call.
func (r *Repository) CreateAttempt(ctx context.Context, q database.Querier, intentID uuid.UUID, attemptNo int, provider, reference string) (*PaymentAttempt, error) {
	a := &PaymentAttempt{IntentID: intentID, AttemptNo: attemptNo, Provider: provider, ProviderReference: reference}
	err := q.QueryRow(ctx, `INSERT INTO payment_attempts (intent_id, attempt_no, provider, provider_reference, state)
		VALUES ($1, $2, $3, $4, 'submitted')
		RETURNING id, state, created_at, updated_at`, intentID, attemptNo, provider, reference).
		Scan(&a.ID, &a.State, &a.CreatedAt, &a.UpdatedAt)
	return a, database.MapError(err)
}

// UpdateAttempt records the observed provider outcome on an attempt.
func (r *Repository) UpdateAttempt(ctx context.Context, q database.Querier, id uuid.UUID, state string, providerStatus, errorClass *string) error {
	_, err := q.Exec(ctx, `UPDATE payment_attempts SET state = $2,
		provider_status = COALESCE($3, provider_status), error_class = COALESCE($4, error_class),
		updated_at = now() WHERE id = $1`, id, state, providerStatus, errorClass)
	return database.MapError(err)
}

// TransitionIntent applies a guarded state transition. It returns false when
// the intent was not in fromState (a concurrent actor won the race).
func (r *Repository) TransitionIntent(ctx context.Context, q database.Querier, id uuid.UUID, from, to string,
	provider, reference, lastErr *string) (bool, error) {
	tag, err := q.Exec(ctx, `UPDATE payment_intents SET state = $3,
		provider = COALESCE($4, provider),
		provider_reference = COALESCE($5, provider_reference),
		last_error = $6, updated_at = now(),
		resolved_at = CASE WHEN $3 IN ('succeeded', 'failed', 'reversed') THEN now() ELSE NULL END
		WHERE id = $1 AND state = $2`, id, from, to, provider, reference, lastErr)
	if err != nil {
		return false, database.MapError(err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetIntentAttempt points the intent at its latest attempt.
func (r *Repository) SetIntentAttempt(ctx context.Context, q database.Querier, intentID, attemptID uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE payment_intents SET current_attempt_id = $2, updated_at = now() WHERE id = $1`, intentID, attemptID)
	return database.MapError(err)
}

// AppendIntentEvent records an immutable audit event.
func (r *Repository) AppendIntentEvent(ctx context.Context, q database.Querier, intentID uuid.UUID, attemptID *uuid.UUID,
	from, to, actor, detail string) error {
	var fromArg *string
	if from != "" {
		fromArg = &from
	}
	_, err := q.Exec(ctx, `INSERT INTO payment_intent_events
		(intent_id, attempt_id, from_state, to_state, actor, detail)
		VALUES ($1, $2, $3, $4, $5, $6)`, intentID, attemptID, fromArg, to, actor, detail)
	return database.MapError(err)
}

// ListUnresolvedIntents returns nonterminal intents due for reconciliation.
func (r *Repository) ListUnresolvedIntents(ctx context.Context, q database.Querier, olderThan time.Time, limit int) ([]PaymentIntent, error) {
	rows, err := q.Query(ctx, `SELECT `+intentColumns+` FROM payment_intents
		WHERE state IN ('submitted', 'processing', 'unknown') AND updated_at < $1
		ORDER BY updated_at LIMIT $2`, olderThan, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]PaymentIntent, 0)
	for rows.Next() {
		i, err := scanIntent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *i)
	}
	return out, database.MapError(rows.Err())
}

// GetLatestAttempt returns the highest-numbered attempt for an intent.
func (r *Repository) GetLatestAttempt(ctx context.Context, q database.Querier, intentID uuid.UUID) (*PaymentAttempt, error) {
	var a PaymentAttempt
	err := q.QueryRow(ctx, `SELECT id, intent_id, attempt_no, provider, provider_reference, state,
			provider_status, error_class, created_at, updated_at
		FROM payment_attempts WHERE intent_id = $1 ORDER BY attempt_no DESC LIMIT 1`, intentID).
		Scan(&a.ID, &a.IntentID, &a.AttemptNo, &a.Provider, &a.ProviderReference, &a.State,
			&a.ProviderStatus, &a.ErrorClass, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &a, nil
}

// GetAttemptByReference resolves one attempt by its owning provider+reference.
func (r *Repository) GetAttemptByReference(ctx context.Context, q database.Querier, provider, reference string) (*PaymentAttempt, error) {
	var a PaymentAttempt
	err := q.QueryRow(ctx, `SELECT id, intent_id, attempt_no, provider, provider_reference, state,
			provider_status, error_class, created_at, updated_at
		FROM payment_attempts WHERE provider = $1 AND provider_reference = $2
		ORDER BY attempt_no DESC LIMIT 1`, provider, reference).
		Scan(&a.ID, &a.IntentID, &a.AttemptNo, &a.Provider, &a.ProviderReference, &a.State,
			&a.ProviderStatus, &a.ErrorClass, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &a, nil
}

// UpdateAttemptOutcomeClass records the routing outcome classification.
func (r *Repository) UpdateAttemptOutcomeClass(ctx context.Context, q database.Querier, id uuid.UUID, class string) error {
	_, err := q.Exec(ctx, `UPDATE payment_attempts SET outcome_classification = $2, updated_at = now() WHERE id = $1`, id, class)
	return database.MapError(err)
}

// CountAttempts returns how many attempts exist for an intent.
func (r *Repository) CountAttempts(ctx context.Context, q database.Querier, intentID uuid.UUID) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT COUNT(*) FROM payment_attempts WHERE intent_id = $1`, intentID).Scan(&n)
	return n, database.MapError(err)
}

// SetPayoutProvider updates the payout projection to the current attempt's
// provider. Historical ownership stays on payment_attempts/routing_decisions.
func (r *Repository) SetPayoutProvider(ctx context.Context, q database.Querier, payoutID uuid.UUID, provider string) error {
	_, err := q.Exec(ctx, `UPDATE payouts SET provider = $2, updated_at = now() WHERE id = $1`, payoutID, provider)
	return database.MapError(err)
}

// ResetIntentAfterPreSubmissionRejection returns a submitted intent to
// 'created' after proof that no network call was made. The attempt row is
// kept as rejected_before_submission history.
func (r *Repository) ResetIntentAfterPreSubmissionRejection(ctx context.Context, q database.Querier, intentID uuid.UUID, errClass string) error {
	_, err := q.Exec(ctx, `UPDATE payment_intents SET state = 'created', provider = NULL,
		provider_reference = NULL, current_attempt_id = NULL, last_error = $2, resolved_at = NULL,
		updated_at = now() WHERE id = $1 AND state = 'submitted'`, intentID, errClass)
	return database.MapError(err)
}

// AdvisoryLockContext serializes funding allocation per provider within the
// current transaction (pg_advisory_xact_lock).
func (r *Repository) AdvisoryLockContext(ctx context.Context, q database.Querier, key string) error {
	_, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, key)
	return database.MapError(err)
}

// ResetIntentForRetry reopens a failed intent for a new attempt. Attempt
// history is preserved; only the active pointer is cleared.
func (r *Repository) ResetIntentForRetry(ctx context.Context, q database.Querier, payoutID uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE payment_intents SET state = 'created', provider_reference = NULL,
		current_attempt_id = NULL, last_error = NULL, resolved_at = NULL, updated_at = now()
		WHERE payout_id = $1 AND state = 'failed'`, payoutID)
	return database.MapError(err)
}

// --- Deposit reconciliation and discrepancy management -------------------

// GetCollectionAccountByAccountNumber resolves the user owning an active
// salary collection account. The account number is authoritative attribution
// for inbound transfers.
func (r *Repository) GetCollectionAccountByAccountNumber(ctx context.Context, q database.Querier, accountNumber string) (uuid.UUID, error) {
	var userID uuid.UUID
	err := q.QueryRow(ctx, `SELECT user_id FROM virtual_accounts
		WHERE account_number = $1 AND status = 'active' LIMIT 1`, accountNumber).Scan(&userID)
	return userID, database.MapError(err)
}

// GetCollectionAccountOwnerByProviderReference resolves the owner of a
// provider-issued collection account reference (for example a Monnify
// reserved account reference).
func (r *Repository) GetCollectionAccountOwnerByProviderReference(ctx context.Context, q database.Querier, provider, providerAccountRef string) (uuid.UUID, error) {
	var userID uuid.UUID
	err := q.QueryRow(ctx, `SELECT user_id FROM virtual_accounts
		WHERE provider = $1 AND provider_account_reference = $2 AND status = 'active' LIMIT 1`,
		provider, providerAccountRef).Scan(&userID)
	return userID, database.MapError(err)
}

// CollectionAccountRef identifies one active provider collection account
// for deposit-discovery reconciliation.
type CollectionAccountRef struct {
	UserID                   uuid.UUID
	ProviderAccountReference string
	AccountNumber            string
}

// ListCollectionAccountsByProvider returns active collection accounts for a
// provider that carry a provider-issued account reference (Monnify
// reserved accounts), oldest first, capped at limit.
func (r *Repository) ListCollectionAccountsByProvider(ctx context.Context, q database.Querier, provider string, limit int) ([]CollectionAccountRef, error) {
	rows, err := q.Query(ctx, `SELECT user_id, provider_account_reference, account_number
		FROM virtual_accounts
		WHERE provider = $1 AND status = 'active' AND provider_account_reference IS NOT NULL
		ORDER BY created_at LIMIT $2`, provider, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	var out []CollectionAccountRef
	for rows.Next() {
		var a CollectionAccountRef
		if err := rows.Scan(&a.UserID, &a.ProviderAccountReference, &a.AccountNumber); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, a)
	}
	return out, database.MapError(rows.Err())
}

// GetCursor returns a named reconciliation cursor.
func (r *Repository) GetCursor(ctx context.Context, q database.Querier, name string) (time.Time, bool, error) {
	var cursor time.Time
	err := q.QueryRow(ctx, `SELECT cursor FROM reconciliation_cursors WHERE name = $1`, name).Scan(&cursor)
	if err != nil {
		if err == pgx.ErrNoRows {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, database.MapError(err)
	}
	return cursor, true, nil
}

// SetCursor persists a reconciliation cursor.
func (r *Repository) SetCursor(ctx context.Context, q database.Querier, name string, cursor time.Time) error {
	_, err := q.Exec(ctx, `INSERT INTO reconciliation_cursors (name, cursor) VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET cursor = EXCLUDED.cursor, updated_at = now()`, name, cursor)
	return database.MapError(err)
}

// StartRun records the beginning of a reconciliation run.
func (r *Repository) StartRun(ctx context.Context, q database.Querier, kind string) (uuid.UUID, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO reconciliation_runs (kind) VALUES ($1) RETURNING id`, kind).Scan(&id)
	return id, database.MapError(err)
}

// FinishRun records the outcome of a reconciliation run.
func (r *Repository) FinishRun(ctx context.Context, q database.Querier, id uuid.UUID, status string, scanned, reconciled, discrepancies int, runErr string) error {
	var e *string
	if runErr != "" {
		e = &runErr
	}
	_, err := q.Exec(ctx, `UPDATE reconciliation_runs SET status = $2, finished_at = now(),
		items_scanned = $3, items_reconciled = $4, discrepancies = $5, error = $6 WHERE id = $1`,
		id, status, scanned, reconciled, discrepancies, e)
	return database.MapError(err)
}

// InsertDiscrepancy records a deduplicated financial discrepancy. It reports
// whether a new row was created (false means it is already open).
func (r *Repository) InsertDiscrepancy(ctx context.Context, q database.Querier, kind, entity, entityID, reference, severity, detail string) (bool, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, reference, severity, detail)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (kind, entity, entity_id) DO NOTHING
		RETURNING id`, kind, entity, entityID, reference, severity, detail).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			return false, nil
		}
		return false, database.MapError(err)
	}
	return true, nil
}

// Discrepancy is an open financial discrepancy.
type Discrepancy struct {
	ID         uuid.UUID  `json:"id"`
	Kind       string     `json:"kind"`
	Entity     string     `json:"entity"`
	EntityID   string     `json:"entity_id"`
	Reference  *string    `json:"reference,omitempty"`
	Severity   string     `json:"severity"`
	Status     string     `json:"status"`
	Detail     string     `json:"detail"`
	DetectedAt time.Time  `json:"detected_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	Resolution *string    `json:"resolution,omitempty"`
}

// ListDiscrepancies returns discrepancies, optionally filtered by status.
func (r *Repository) ListDiscrepancies(ctx context.Context, q database.Querier, status string, limit int) ([]Discrepancy, error) {
	rows, err := q.Query(ctx, `SELECT id, kind, entity, entity_id, reference, severity, status, detail,
		detected_at, resolved_at, resolution FROM financial_discrepancies
		WHERE ($1 = '' OR status = $1) ORDER BY detected_at DESC LIMIT $2`, status, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Discrepancy, 0)
	for rows.Next() {
		var d Discrepancy
		if err := rows.Scan(&d.ID, &d.Kind, &d.Entity, &d.EntityID, &d.Reference, &d.Severity, &d.Status,
			&d.Detail, &d.DetectedAt, &d.ResolvedAt, &d.Resolution); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, d)
	}
	return out, database.MapError(rows.Err())
}

// ResolveDiscrepancy updates a discrepancy and appends an immutable event.
// It never alters ledger entries: resolution is a review action only.
func (r *Repository) ResolveDiscrepancy(ctx context.Context, q database.Querier, id uuid.UUID, status, resolution, actor string) error {
	if status != "acknowledged" && status != "resolved" && status != "ignored" {
		return errors.New("payout: invalid discrepancy status")
	}
	tag, err := q.Exec(ctx, `UPDATE financial_discrepancies SET status = $2, resolution = $3,
		resolved_at = CASE WHEN $2 IN ('resolved', 'ignored') THEN now() ELSE resolved_at END
		WHERE id = $1`, id, status, resolution)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	_, err = q.Exec(ctx, `INSERT INTO discrepancy_events (discrepancy_id, actor, action, detail)
		VALUES ($1, $2, $3, $4)`, id, actor, status, resolution)
	return database.MapError(err)
}
