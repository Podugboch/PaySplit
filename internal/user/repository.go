package user

import (
	"context"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository is the PostgreSQL-backed user store.
type Repository struct{}

// NewRepository returns a user repository.
func NewRepository() *Repository { return &Repository{} }

const userColumns = `id, email, password_hash, first_name, last_name, phone, role, status,
	token_version, email_verified_at, kyc_status, kyc_tier, created_at, updated_at`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName, &u.Phone,
		&u.Role, &u.Status, &u.TokenVersion, &u.EmailVerifiedAt, &u.KYCStatus, &u.KYCTier, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &u, nil
}

// Create inserts a new user and populates generated columns.
func (r *Repository) Create(ctx context.Context, q database.Querier, u *User) error {
	err := q.QueryRow(ctx, `INSERT INTO users (email, password_hash, first_name, last_name, phone)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, role, status, token_version, kyc_status, kyc_tier, created_at, updated_at`,
		u.Email, u.PasswordHash, u.FirstName, u.LastName, u.Phone).
		Scan(&u.ID, &u.Role, &u.Status, &u.TokenVersion, &u.KYCStatus, &u.KYCTier, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return database.MapError(err)
	}
	return nil
}

// GetByID loads a user by primary key.
func (r *Repository) GetByID(ctx context.Context, q database.Querier, id uuid.UUID) (*User, error) {
	return scanUser(q.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id))
}

// GetByEmail loads a user by case-insensitive email.
func (r *Repository) GetByEmail(ctx context.Context, q database.Querier, email string) (*User, error) {
	return scanUser(q.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE lower(email) = lower($1)`, email))
}

// UpdateProfile updates editable profile fields.
func (r *Repository) UpdateProfile(ctx context.Context, q database.Querier, id uuid.UUID, firstName, lastName string, phone *string) (*User, error) {
	return scanUser(q.QueryRow(ctx, `UPDATE users
		SET first_name = $2, last_name = $3, phone = $4, updated_at = now()
		WHERE id = $1
		RETURNING `+userColumns, id, firstName, lastName, phone))
}

// RevokeRefreshTokens revokes all live refresh tokens for a user (used when
// KYC privileges are reset, e.g. after a verified-name profile change).
func (r *Repository) RevokeRefreshTokens(ctx context.Context, q database.Querier, id uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE auth_refresh_tokens SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL`, id)
	return database.MapError(err)
}

// SetEmailVerified marks the email as verified.
func (r *Repository) SetEmailVerified(ctx context.Context, q database.Querier, id uuid.UUID) error {
	tag, err := q.Exec(ctx, `UPDATE users SET email_verified_at = now(), updated_at = now() WHERE id = $1`, id)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// UpdatePassword replaces the password hash.
func (r *Repository) UpdatePassword(ctx context.Context, q database.Querier, id uuid.UUID, hash string) error {
	tag, err := q.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, id, hash)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// BumpTokenVersion increments the account security version, revoking every
// outstanding access token (session rows are revoked separately by auth).
func (r *Repository) BumpTokenVersion(ctx context.Context, q database.Querier, id uuid.UUID) error {
	tag, err := q.Exec(ctx, `UPDATE users SET token_version = token_version + 1, updated_at = now() WHERE id = $1`, id)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// SetStatus changes account status and bumps the token version, so a
// suspension (or reactivation) immediately invalidates live sessions.
func (r *Repository) SetStatus(ctx context.Context, q database.Querier, id uuid.UUID, status string) (*User, error) {
	return scanUser(q.QueryRow(ctx, `UPDATE users
		SET status = $2, token_version = token_version + 1, updated_at = now()
		WHERE id = $1 RETURNING `+userColumns, id, status))
}

// SetRole changes account role and bumps the token version, so demotion
// (or promotion) takes effect on the very next request rather than at
// access-token expiry.
func (r *Repository) SetRole(ctx context.Context, q database.Querier, id uuid.UUID, role string) (*User, error) {
	return scanUser(q.QueryRow(ctx, `UPDATE users
		SET role = $2, token_version = token_version + 1, updated_at = now()
		WHERE id = $1 RETURNING `+userColumns, id, role))
}

// UpdateKYC persists the KYC state machine outcome on the user.
func (r *Repository) UpdateKYC(ctx context.Context, q database.Querier, id uuid.UUID, status string, tier int) error {
	tag, err := q.Exec(ctx, `UPDATE users SET kyc_status = $2, kyc_tier = $3, updated_at = now() WHERE id = $1`,
		id, status, tier)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// CountPayoutsSince sums payout amounts for a user since a timestamp. It is
// used for KYC tier daily limits.
func (r *Repository) CountPayoutsSince(ctx context.Context, q database.Querier, userID uuid.UUID, since time.Time) (int64, error) {
	var total int64
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo), 0) FROM payouts
		WHERE user_id = $1 AND created_at >= $2 AND status IN ('pending','processing','success')`,
		userID, since).Scan(&total)
	if err != nil {
		return 0, database.MapError(err)
	}
	return total, nil
}
