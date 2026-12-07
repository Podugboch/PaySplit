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
	tier_awarded, failure_reason, metadata, created_at, updated_at,
	identifier_fingerprint, verified_first_name, verified_last_name, verified_dob`

func scanVerification(row pgx.Row) (*Verification, error) {
	var v Verification
	err := row.Scan(&v.ID, &v.UserID, &v.Provider, &v.IDType, &v.IdentifierMasked, &v.Status,
		&v.ProviderReference, &v.ProviderVerificationID, &v.FaceMatchStatus, &v.LivenessStatus,
		&v.TierAwarded, &v.FailureReason, &v.Metadata, &v.CreatedAt, &v.UpdatedAt,
		&v.IdentifierFingerprint, &v.VerifiedFirstName, &v.VerifiedLastName, &v.VerifiedDOB)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &v, nil
}

// Create inserts a pending verification.
func (r *Repository) Create(ctx context.Context, q database.Querier, v *Verification) error {
	err := q.QueryRow(ctx, `INSERT INTO kyc_verifications
		(user_id, provider, id_type, identifier_masked, status, metadata, identifier_fingerprint)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at, updated_at`,
		v.UserID, v.Provider, v.IDType, v.IdentifierMasked, v.Status, v.Metadata, v.IdentifierFingerprint).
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

// SetVerifiedDemographics snapshots the authoritative demographics returned
// by the provider on a verification attempt (pending rows only in practice;
// called before tier awarding).
func (r *Repository) SetVerifiedDemographics(ctx context.Context, q database.Querier, id uuid.UUID, firstName, lastName, dob string) error {
	_, err := q.Exec(ctx, `UPDATE kyc_verifications
		SET verified_first_name = $2, verified_last_name = $3, verified_dob = $4, updated_at = now()
		WHERE id = $1`, id, firstName, lastName, dob)
	return database.MapError(err)
}

// FindVerifiedIdentityOwner returns the user that owns a VERIFIED identity
// fingerprint (any key version), if one exists. Historical masked-only
// records have fingerprint ” and therefore never match — they require
// re-verification and are never treated as securely bound.
func (r *Repository) FindVerifiedIdentityOwner(ctx context.Context, q database.Querier, provider, idType string, fingerprints []string) (uuid.UUID, bool, error) {
	if len(fingerprints) == 0 {
		return uuid.Nil, false, nil
	}
	var userID uuid.UUID
	err := q.QueryRow(ctx, `SELECT user_id FROM kyc_verifications
		WHERE provider = $1 AND id_type = $2 AND status = 'verified'
		  AND identifier_fingerprint = ANY($3)
		ORDER BY created_at LIMIT 1`, provider, idType, fingerprints).Scan(&userID)
	if err != nil {
		if isNoRowsKYC(err) {
			return uuid.Nil, false, nil
		}
		return uuid.Nil, false, database.MapError(err)
	}
	return userID, true, nil
}

// HasUsableLivenessSession reports whether a verified, unconsumed liveness
// session row exists for this user with the given provider session id.
func (r *Repository) HasUsableLivenessSession(ctx context.Context, q database.Querier, userID uuid.UUID, providerSessionID string) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM kyc_verifications
		WHERE user_id = $1 AND id_type = 'liveness' AND status = 'verified'
		  AND provider_verification_id = $2
		  AND COALESCE(metadata->>'liveness_consumed', '') <> 'true')`,
		userID, providerSessionID).Scan(&ok)
	if err != nil {
		return false, database.MapError(err)
	}
	return ok, nil
}

// ConsumeLivenessSession marks a liveness session used (single-use replay
// prevention, PaySplit-side).
func (r *Repository) ConsumeLivenessSession(ctx context.Context, q database.Querier, userID uuid.UUID, providerSessionID string) error {
	_, err := q.Exec(ctx, `UPDATE kyc_verifications
		SET metadata = metadata || '{"liveness_consumed": true}'::jsonb, updated_at = now()
		WHERE user_id = $1 AND id_type = 'liveness' AND provider_verification_id = $2`,
		userID, providerSessionID)
	return database.MapError(err)
}

func isNoRowsKYC(err error) bool { return err == pgx.ErrNoRows }

// ClearIdentifierFingerprint removes the fingerprint from a pending attempt
// (same-user re-verification: an earlier verified row already owns the
// fingerprint under the unique index, so this attempt finalizes without it).
func (r *Repository) ClearIdentifierFingerprint(ctx context.Context, q database.Querier, id uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE kyc_verifications SET identifier_fingerprint = '', updated_at = now() WHERE id = $1`, id)
	return database.MapError(err)
}

// ClaimLivenessSession atomically marks a verified liveness session consumed
// (single-use). Returns false when the session does not exist for this user,
// is not verified, or was already claimed — including by a concurrent
// submission that claimed it first. Claiming happens before the provider
// face-match call, so a failed provider check also burns the session
// (matching the provider's own single-use semantics); users simply create
// a fresh session to retry.
func (r *Repository) ClaimLivenessSession(ctx context.Context, q database.Querier, userID uuid.UUID, providerSessionID string) (bool, error) {
	tag, err := q.Exec(ctx, `UPDATE kyc_verifications
		SET metadata = COALESCE(metadata, '{}'::jsonb) || '{"liveness_consumed": true}'::jsonb,
		    updated_at = now()
		WHERE user_id = $1 AND id_type = 'liveness' AND status = 'verified'
		  AND provider_verification_id = $2
		  AND COALESCE(metadata->>'liveness_consumed', '') <> 'true'`,
		userID, providerSessionID)
	if err != nil {
		return false, database.MapError(err)
	}
	return tag.RowsAffected() == 1, nil
}
