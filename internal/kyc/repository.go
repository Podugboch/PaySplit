package kyc

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists KYC verification attempts.
type Repository struct{}

// NewRepository returns a KYC repository.
func NewRepository() *Repository { return &Repository{} }

const verificationColumns = `id, user_id, provider, id_type, identifier_masked, status,
	provider_reference, provider_verification_id, face_match_status, liveness_status,
	tier_awarded, failure_reason, metadata, created_at, updated_at`

func scanVerification(row pgx.Row) (*Verification, error) {
	var v Verification
	err := row.Scan(&v.ID, &v.UserID, &v.Provider, &v.IDType, &v.IdentifierMasked, &v.Status,
		&v.ProviderReference, &v.ProviderVerificationID, &v.FaceMatchStatus, &v.LivenessStatus,
		&v.TierAwarded, &v.FailureReason, &v.Metadata, &v.CreatedAt, &v.UpdatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &v, nil
}

// Create inserts a pending verification.
func (r *Repository) Create(ctx context.Context, q database.Querier, v *Verification) error {
	err := q.QueryRow(ctx, `INSERT INTO kyc_verifications
		(user_id, provider, id_type, identifier_masked, status, metadata)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, created_at, updated_at`,
		v.UserID, v.Provider, v.IDType, v.IdentifierMasked, v.Status, v.Metadata).
		Scan(&v.ID, &v.CreatedAt, &v.UpdatedAt)
	return database.MapError(err)
}

// SetProviderReference attaches the provider's reference to an attempt.
func (r *Repository) SetProviderReference(ctx context.Context, q database.Querier, id uuid.UUID, ref string) error {
	_, err := q.Exec(ctx, `UPDATE kyc_verifications SET provider_reference = $2, updated_at = now() WHERE id = $1`, id, ref)
	return database.MapError(err)
}

// Finalize records the outcome of an attempt. Only a pending attempt can be
// finalized: a concurrent duplicate webhook (or a late provider callback for
// an attempt already settled synchronously) affects zero rows and gets
// ErrConflict instead of double-finalizing or double-notifying.
func (r *Repository) Finalize(ctx context.Context, q database.Querier, id uuid.UUID, status string, tier *int, reason *string) error {
	tag, err := q.Exec(ctx, `UPDATE kyc_verifications
		SET status = $2, tier_awarded = $3, failure_reason = $4, updated_at = now()
		WHERE id = $1 AND status = 'pending'`, id, status, tier, reason)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrConflict
	}
	return nil
}

// LatestByUser returns the newest attempt per type.
func (r *Repository) LatestByUser(ctx context.Context, q database.Querier, userID uuid.UUID) ([]Verification, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT ON (id_type) `+verificationColumns+`
		FROM kyc_verifications WHERE user_id = $1
		ORDER BY id_type, created_at DESC`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Verification, 0)
	for rows.Next() {
		v, err := scanVerification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, database.MapError(rows.Err())
}

// GetByProviderReference loads an attempt for webhook reconciliation.
func (r *Repository) GetByProviderReference(ctx context.Context, q database.Querier, provider, ref string) (*Verification, error) {
	return scanVerification(q.QueryRow(ctx, `SELECT `+verificationColumns+`
		FROM kyc_verifications WHERE provider = $1 AND provider_reference = $2`, provider, ref))
}

// GetByID loads one attempt owned by a user (used for liveness sessions).
func (r *Repository) GetByID(ctx context.Context, q database.Querier, userID, id uuid.UUID) (*Verification, error) {
	return scanVerification(q.QueryRow(ctx, `SELECT `+verificationColumns+`
		FROM kyc_verifications WHERE id = $1 AND user_id = $2`, id, userID))
}

// SetProviderOutcome records Bytid's verification/session id and the
// face-match / liveness outcomes for an attempt. Any argument may be nil (or
// empty for the id) to leave that aspect to a later update.
func (r *Repository) SetProviderOutcome(ctx context.Context, q database.Querier, id uuid.UUID,
	providerVerificationID, faceMatchStatus, livenessStatus *string) error {
	_, err := q.Exec(ctx, `UPDATE kyc_verifications
		SET provider_verification_id = COALESCE($2, provider_verification_id),
		    face_match_status = COALESCE($3, face_match_status),
		    liveness_status = COALESCE($4, liveness_status),
		    updated_at = now()
		WHERE id = $1`, id, providerVerificationID, faceMatchStatus, livenessStatus)
	return database.MapError(err)
}

// CreateWebhookVerification records a provider-initiated verification (e.g.
// a liveness result for a session PaySplit did not create synchronously) with
// its reference.
func (r *Repository) CreateWebhookVerification(ctx context.Context, q database.Querier, v *Verification) error {
	if v.Provider == "" {
		v.Provider = ProviderBytid
	}
	err := q.QueryRow(ctx, `INSERT INTO kyc_verifications
		(user_id, provider, id_type, identifier_masked, status, provider_reference, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at, updated_at`,
		v.UserID, v.Provider, v.IDType, v.IdentifierMasked, v.Status, v.ProviderReference, v.Metadata).
		Scan(&v.ID, &v.CreatedAt, &v.UpdatedAt)
	return database.MapError(err)
}

// RecordWebhookEvent stores a Bytid webhook receipt unless already seen. It
// returns the event row id and whether it was newly inserted, mirroring the
// Paystack webhook deduplication in internal/webhook.
func (r *Repository) RecordWebhookEvent(ctx context.Context, q database.Querier, eventID, eventType, payloadHash string) (uuid.UUID, bool, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (provider, event_id) DO NOTHING
		RETURNING id`, ProviderBytid, eventID, eventType, payloadHash).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			return uuid.Nil, false, nil
		}
		return uuid.Nil, false, database.MapError(err)
	}
	return id, true, nil
}

// WebhookEventStatus returns the processing state of a Bytid webhook event.
func (r *Repository) WebhookEventStatus(ctx context.Context, q database.Querier, eventID string) (uuid.UUID, string, error) {
	var id uuid.UUID
	var status string
	err := q.QueryRow(ctx, `SELECT id, status FROM webhook_events WHERE provider = $1 AND event_id = $2`,
		ProviderBytid, eventID).Scan(&id, &status)
	return id, status, database.MapError(err)
}

// MarkWebhookEvent updates a Bytid webhook event's processing outcome.
func (r *Repository) MarkWebhookEvent(ctx context.Context, q database.Querier, id uuid.UUID, status, errMsg string) error {
	var e *string
	if errMsg != "" {
		e = &errMsg
	}
	_, err := q.Exec(ctx, `UPDATE webhook_events SET status = $2, error = $3, processed_at = now() WHERE id = $1`, id, status, e)
	return database.MapError(err)
}
