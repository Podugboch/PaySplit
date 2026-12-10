package mfa

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists MFA factors.
type Repository struct{ db *database.DB }

// NewRepository returns an MFA repository.
func NewRepository(db *database.DB) *Repository { return &Repository{db: db} }

func (r *Repository) createFactor(ctx context.Context, tx pgx.Tx, id, userID uuid.UUID, kind, label, secretCipher, credentialID string) error {
	_, err := tx.Exec(ctx, `INSERT INTO user_mfa_factors (id, user_id, kind, label, secret_cipher, credential_id)
		VALUES ($1,$2,$3,$4,$5,$6)`, id, userID, kind, label, secretCipher, credentialID)
	return database.MapError(err)
}
