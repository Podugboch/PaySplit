package beneficiary

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists beneficiaries.
type Repository struct{}

// NewRepository returns a beneficiary repository.
func NewRepository() *Repository { return &Repository{} }

const columns = `id, user_id, name, bank_code, bank_name, account_number, account_name,
	recipient_code, status, created_at, updated_at, deleted_at,
	first_seen_at, destination_version, destination_changed_at, destination_digest`

func scan(row pgx.Row) (*Beneficiary, error) {
	var b Beneficiary
	err := row.Scan(&b.ID, &b.UserID, &b.Name, &b.BankCode, &b.BankName, &b.AccountNumber,
		&b.AccountName, &b.RecipientCode, &b.Status, &b.CreatedAt, &b.UpdatedAt, &b.DeletedAt,
		&b.FirstSeenAt, &b.DestinationVersion, &b.DestinationChangedAt, &b.DestinationDigest)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &b, nil
}

// Create inserts a beneficiary.
func (r *Repository) Create(ctx context.Context, q database.Querier, b *Beneficiary) error {
	if b.DestinationVersion < 1 {
		b.DestinationVersion = 1
	}
	err := q.QueryRow(ctx, `INSERT INTO beneficiaries
		(user_id, name, bank_code, bank_name, account_number, account_name, recipient_code, status,
		 first_seen_at, destination_version, destination_changed_at, destination_digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), $9, $10, $11)
		RETURNING id, created_at, updated_at, first_seen_at`,
		b.UserID, b.Name, b.BankCode, b.BankName, b.AccountNumber, b.AccountName, b.RecipientCode, b.Status,
		b.DestinationVersion, b.DestinationChangedAt, b.DestinationDigest).
		Scan(&b.ID, &b.CreatedAt, &b.UpdatedAt, &b.FirstSeenAt)
	return database.MapError(err)
}

// GetForUser loads an active beneficiary enforcing ownership.
func (r *Repository) GetForUser(ctx context.Context, q database.Querier, id, userID uuid.UUID) (*Beneficiary, error) {
	return scan(q.QueryRow(ctx, `SELECT `+columns+` FROM beneficiaries
		WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, id, userID))
}

// GetByID loads any beneficiary (used by payout workers).
func (r *Repository) GetByID(ctx context.Context, q database.Querier, id uuid.UUID) (*Beneficiary, error) {
	return scan(q.QueryRow(ctx, `SELECT `+columns+` FROM beneficiaries WHERE id = $1`, id))
}

// List returns a user's active beneficiaries.
func (r *Repository) List(ctx context.Context, q database.Querier, userID uuid.UUID, limit, offset int) ([]Beneficiary, error) {
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM beneficiaries
		WHERE user_id = $1 AND deleted_at IS NULL
		ORDER BY created_at DESC LIMIT $2 OFFSET $3`, userID, limit, offset)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Beneficiary, 0)
	for rows.Next() {
		b, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, database.MapError(rows.Err())
}

// Update changes the mutable fields of a beneficiary.
func (r *Repository) Update(ctx context.Context, q database.Querier, b *Beneficiary) (*Beneficiary, error) {
	return scan(q.QueryRow(ctx, `UPDATE beneficiaries
		SET name = $3, bank_code = $4, bank_name = $5, account_number = $6,
		    account_name = $7, recipient_code = $8, status = $9, updated_at = now(),
		    destination_version = $10, destination_changed_at = $11, destination_digest = $12
		WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL
		RETURNING `+columns,
		b.ID, b.UserID, b.Name, b.BankCode, b.BankName, b.AccountNumber, b.AccountName, b.RecipientCode, b.Status,
		b.DestinationVersion, b.DestinationChangedAt, b.DestinationDigest))
}

// SoftDelete archives a beneficiary.
func (r *Repository) SoftDelete(ctx context.Context, q database.Querier, id, userID uuid.UUID) error {
	tag, err := q.Exec(ctx, `UPDATE beneficiaries SET deleted_at = now(), status = 'archived', updated_at = now()
		WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, id, userID)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// CountActive returns how many active beneficiaries a user has (used by tests
// and limits).
func (r *Repository) CountActive(ctx context.Context, q database.Querier, userID uuid.UUID) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT COUNT(*) FROM beneficiaries WHERE user_id = $1 AND deleted_at IS NULL`, userID).Scan(&n)
	return n, database.MapError(err)
}
