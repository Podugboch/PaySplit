package payout

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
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
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO salary_deposits
		(user_id, amount_kobo, provider, provider_reference, status, paid_at, raw_event)
		VALUES ($1, $2, $3, $4, 'received', $5, $6)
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

// GetDepositForUpdate locks a deposit for processing.
func (r *Repository) GetDepositForUpdate(ctx context.Context, q database.Querier, id uuid.UUID) (*SalaryDeposit, error) {
	var d SalaryDeposit
	err := q.QueryRow(ctx, `SELECT id, user_id, amount_kobo, provider, provider_reference, status, paid_at, created_at
		FROM salary_deposits WHERE id = $1 FOR UPDATE`, id).
		Scan(&d.ID, &d.UserID, &d.AmountKobo, &d.Provider, &d.ProviderReference, &d.Status, &d.PaidAt, &d.CreatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &d, nil
}

// SetDepositStatus updates a deposit's processing state.
func (r *Repository) SetDepositStatus(ctx context.Context, q database.Querier, id uuid.UUID, status string) error {
	_, err := q.Exec(ctx, `UPDATE salary_deposits SET status = $2, updated_at = now() WHERE id = $1`, id, status)
	return database.MapError(err)
}

const payoutColumns = `id, user_id, execution_id, allocation_id, beneficiary_id, amount_kobo,
	reference, provider, recipient_code, status, transfer_code, provider_reference,
	attempts, last_error, created_at, updated_at, processed_at`

func scanPayout(row pgx.Row) (*Payout, error) {
	var p Payout
	err := row.Scan(&p.ID, &p.UserID, &p.ExecutionID, &p.AllocationID, &p.BeneficiaryID, &p.AmountKobo,
		&p.Reference, &p.Provider, &p.RecipientCode, &p.Status, &p.TransferCode, &p.ProviderReference,
		&p.Attempts, &p.LastError, &p.CreatedAt, &p.UpdatedAt, &p.ProcessedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &p, nil
}

// CreatePayout inserts a payout.
func (r *Repository) CreatePayout(ctx context.Context, q database.Querier, p *Payout) error {
	err := q.QueryRow(ctx, `INSERT INTO payouts
		(user_id, execution_id, allocation_id, beneficiary_id, amount_kobo, reference, provider, recipient_code, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, attempts, created_at, updated_at`,
		p.UserID, p.ExecutionID, p.AllocationID, p.BeneficiaryID, p.AmountKobo, p.Reference,
		p.Provider, p.RecipientCode, p.Status).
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
