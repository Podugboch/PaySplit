package auth

import (
	"context"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Purposes for one-time tokens.
const (
	PurposeEmailVerification = "email_verification"
	PurposePasswordReset     = "password_reset"
)

// RefreshToken is a persisted refresh-token record.
type RefreshToken struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	FamilyID   uuid.UUID
	TokenHash  string
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	ReplacedBy *uuid.UUID
}

// Repository persists auth tokens.
type Repository struct{}

// NewRepository returns an auth token repository.
func NewRepository() *Repository { return &Repository{} }

// CreateRefreshToken stores a hashed refresh token.
func (r *Repository) CreateRefreshToken(ctx context.Context, q database.Querier, userID, familyID uuid.UUID,
	hash string, expiresAt time.Time, userAgent, ip string) (uuid.UUID, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO auth_refresh_tokens
		(user_id, family_id, token_hash, expires_at, user_agent, ip)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::inet)
		RETURNING id`,
		userID, familyID, hash, expiresAt, truncate(userAgent, 512), ip).Scan(&id)
	return id, database.MapError(err)
}

// GetRefreshTokenForUpdate locks a refresh token row by hash.
func (r *Repository) GetRefreshTokenForUpdate(ctx context.Context, q database.Querier, hash string) (*RefreshToken, error) {
	var t RefreshToken
	err := q.QueryRow(ctx, `SELECT id, user_id, family_id, token_hash, expires_at, revoked_at, replaced_by
		FROM auth_refresh_tokens WHERE token_hash = $1 FOR UPDATE`, hash).
		Scan(&t.ID, &t.UserID, &t.FamilyID, &t.TokenHash, &t.ExpiresAt, &t.RevokedAt, &t.ReplacedBy)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &t, nil
}

// RevokeRefreshToken marks a token revoked, optionally recording its successor.
func (r *Repository) RevokeRefreshToken(ctx context.Context, q database.Querier, id uuid.UUID, replacedBy *uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE auth_refresh_tokens SET revoked_at = now(), replaced_by = $2
		WHERE id = $1 AND revoked_at IS NULL`, id, replacedBy)
	return database.MapError(err)
}

// RevokeFamily revokes every token in a rotation family (reuse detection or
// logout).
func (r *Repository) RevokeFamily(ctx context.Context, q database.Querier, familyID uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE auth_refresh_tokens SET revoked_at = now()
		WHERE family_id = $1 AND revoked_at IS NULL`, familyID)
	return database.MapError(err)
}

// RevokeAllForUser revokes every refresh token for a user (password reset).
func (r *Repository) RevokeAllForUser(ctx context.Context, q database.Querier, userID uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE auth_refresh_tokens SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return database.MapError(err)
}

// CreateOneTimeToken stores a hashed single-use token.
func (r *Repository) CreateOneTimeToken(ctx context.Context, q database.Querier, userID uuid.UUID, purpose, hash string, expiresAt time.Time) error {
	_, err := q.Exec(ctx, `INSERT INTO auth_one_time_tokens (user_id, purpose, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)`, userID, purpose, hash, expiresAt)
	return database.MapError(err)
}

// ConsumeOneTimeToken atomically marks a token used and returns its user id.
func (r *Repository) ConsumeOneTimeToken(ctx context.Context, q database.Querier, purpose, hash string) (uuid.UUID, error) {
	var id, userID uuid.UUID
	var expiresAt time.Time
	var usedAt *time.Time
	err := q.QueryRow(ctx, `SELECT id, user_id, expires_at, used_at
		FROM auth_one_time_tokens WHERE token_hash = $1 AND purpose = $2 FOR UPDATE`, hash, purpose).
		Scan(&id, &userID, &expiresAt, &usedAt)
	if err != nil {
		return uuid.Nil, database.MapError(err)
	}
	if usedAt != nil || time.Now().After(expiresAt) {
		return uuid.Nil, pgx.ErrNoRows
	}
	if _, err := q.Exec(ctx, `UPDATE auth_one_time_tokens SET used_at = now() WHERE id = $1`, id); err != nil {
		return uuid.Nil, database.MapError(err)
	}
	return userID, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
