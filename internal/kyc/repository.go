package kyc

import (
	"context"
	"fmt"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists KYC verification attempts.
type Repository struct {
	cipher *dataprotection.Cipher
}

// NewRepository returns a KYC repository (legacy plaintext demographics).
func NewRepository() *Repository { return &Repository{} }

// NewRepositoryWithCipher returns a repository that stores verified
// demographics encrypted (Phase 12) and decrypts them on read.
func NewRepositoryWithCipher(c *dataprotection.Cipher) *Repository { return &Repository{cipher: c} }

const demographicsPurpose = "kyc_demographics"

const verificationColumns = `id, user_id, provider, id_type, identifier_masked, status,
	provider_reference, provider_verification_id, face_match_status, liveness_status,
	tier_awarded, failure_reason, metadata, created_at, updated_at,
	identifier_fingerprint, verified_first_name, verified_last_name, verified_dob,
	verified_first_name_cipher, verified_last_name_cipher, verified_dob_cipher`

func (r *Repository) demographic(recordID uuid.UUID, field, plain string, cipherText *string) (string, error) {
	if cipherText != nil && *cipherText != "" {
		if r.cipher == nil {
			return "", fmt.Errorf("kyc demographics encrypted but no cipher configured")
		}
		return r.cipher.Decrypt(demographicsPurpose, recordID.String(), field, *cipherText)
	}
	return plain, nil
}

func (r *Repository) scanVerification(row pgx.Row) (*Verification, error) {
	var v Verification
	var firstC, lastC, dobC *string
	err := row.Scan(&v.ID, &v.UserID, &v.Provider, &v.IDType, &v.IdentifierMasked, &v.Status,
		&v.ProviderReference, &v.ProviderVerificationID, &v.FaceMatchStatus, &v.LivenessStatus,
		&v.TierAwarded, &v.FailureReason, &v.Metadata, &v.CreatedAt, &v.UpdatedAt,
		&v.IdentifierFingerprint, &v.VerifiedFirstName, &v.VerifiedLastName, &v.VerifiedDOB,
		&firstC, &lastC, &dobC)
	if err != nil {
		return nil, database.MapError(err)
	}
	var derr error
	if v.VerifiedFirstName, derr = r.demographic(v.ID, "verified_first_name", v.VerifiedFirstName, firstC); derr != nil {
		return nil, derr
	}
	if v.VerifiedLastName, derr = r.demographic(v.ID, "verified_last_name", v.VerifiedLastName, lastC); derr != nil {
		return nil, derr
	}
	if v.VerifiedDOB, derr = r.demographic(v.ID, "verified_dob", v.VerifiedDOB, dobC); derr != nil {
		return nil, derr
	}
	return &v, nil
}

func scanVerification(row pgx.Row) (*Verification, error) {
	return (&Repository{}).scanVerification(row)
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
		v, err := r.scanVerification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, database.MapError(rows.Err())
}

// GetByProviderReference loads an attempt for webhook reconciliation.
func (r *Repository) GetByProviderReference(ctx context.Context, q database.Querier, provider, ref string) (*Verification, error) {
	return r.scanVerification(q.QueryRow(ctx, `SELECT `+verificationColumns+`
		FROM kyc_verifications WHERE provider = $1 AND provider_reference = $2`, provider, ref))
}

// GetByID loads one attempt owned by a user (used for liveness sessions).
func (r *Repository) GetByID(ctx context.Context, q database.Querier, userID, id uuid.UUID) (*Verification, error) {
	return r.scanVerification(q.QueryRow(ctx, `SELECT `+verificationColumns+`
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
// RecordWebhookEvent stores a Bytid webhook receipt unless already seen.
// conflict=true means the event ID existed with a different payload hash.
func (r *Repository) RecordWebhookEvent(ctx context.Context, q database.Querier, eventID, eventType, payloadHash string) (uuid.UUID, bool, bool, string, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (provider, event_id) DO NOTHING
		RETURNING id`, ProviderBytid, eventID, eventType, payloadHash).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			var existingID uuid.UUID
			var existingHash string
			if serr := q.QueryRow(ctx, `SELECT id, payload_sha256 FROM webhook_events WHERE provider=$1 AND event_id=$2`, ProviderBytid, eventID).Scan(&existingID, &existingHash); serr != nil {
				return uuid.Nil, false, false, "", database.MapError(serr)
			}
			if existingHash != payloadHash {
				_, _ = q.Exec(ctx, `UPDATE webhook_events SET conflict_detected_at=now(), updated_at=now() WHERE id=$1 AND conflict_detected_at IS NULL`, existingID)
				return existingID, false, true, existingHash, nil
			}
			return existingID, false, false, existingHash, nil
		}
		return uuid.Nil, false, false, "", database.MapError(err)
	}
	return id, true, false, "", nil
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
	if r.cipher != nil {
		enc := func(field, val string) (*string, error) {
			if val == "" {
				return nil, nil
			}
			ct, err := r.cipher.Encrypt(demographicsPurpose, id.String(), field, val)
			if err != nil {
				return nil, err
			}
			return &ct, nil
		}
		fc, err := enc("verified_first_name", firstName)
		if err != nil {
			return err
		}
		lc, err := enc("verified_last_name", lastName)
		if err != nil {
			return err
		}
		dc, err := enc("verified_dob", dob)
		if err != nil {
			return err
		}
		_, err = q.Exec(ctx, `UPDATE kyc_verifications
			SET verified_first_name = '', verified_last_name = '', verified_dob = '',
			    verified_first_name_cipher = $2, verified_last_name_cipher = $3, verified_dob_cipher = $4, updated_at = now()
			WHERE id = $1`, id, fc, lc, dc)
		return database.MapError(err)
	}
	_, err := q.Exec(ctx, `UPDATE kyc_verifications
		SET verified_first_name = $2, verified_last_name = $3, verified_dob = $4, updated_at = now()
		WHERE id = $1`, id, firstName, lastName, dob)
	return database.MapError(err)
}

// BackfillDemographicsEncryption encrypts legacy plaintext demographics
// in bounded, resumable batches: rows are selected where any plaintext
// field is present and its ciphertext is missing; each row is rewritten
// with ciphertext and blanked plaintext. Safe to re-run (idempotent).
func (r *Repository) BackfillDemographicsEncryption(ctx context.Context, q database.Querier, limit int) (int, error) {
	if r.cipher == nil {
		return 0, fmt.Errorf("kyc demographics backfill requires a cipher")
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := q.Query(ctx, `SELECT id, verified_first_name, verified_last_name, verified_dob
		FROM kyc_verifications
		WHERE (verified_first_name <> '' OR verified_last_name <> '' OR verified_dob <> '')
		  AND (verified_first_name_cipher IS NULL OR verified_last_name_cipher IS NULL OR verified_dob_cipher IS NULL)
		ORDER BY created_at LIMIT $1`, limit)
	if err != nil {
		return 0, database.MapError(err)
	}
	defer rows.Close()
	type pending struct {
		id               uuid.UUID
		first, last, dob string
	}
	var batch []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.first, &p.last, &p.dob); err != nil {
			return 0, database.MapError(err)
		}
		batch = append(batch, p)
	}
	if err := rows.Err(); err != nil {
		return 0, database.MapError(err)
	}
	rows.Close()
	done := 0
	for _, p := range batch {
		enc := func(field, val string) (*string, error) {
			if val == "" {
				return nil, nil
			}
			ct, err := r.cipher.Encrypt(demographicsPurpose, p.id.String(), field, val)
			if err != nil {
				return nil, err
			}
			return &ct, nil
		}
		fc, err := enc("verified_first_name", p.first)
		if err != nil {
			return done, err
		}
		lc, err := enc("verified_last_name", p.last)
		if err != nil {
			return done, err
		}
		dc, err := enc("verified_dob", p.dob)
		if err != nil {
			return done, err
		}
		// Optimistic guard: only rewrite if plaintext still matches what
		// was selected. A concurrent writer (new demographics) changes
		// the plaintext/ciphertext, so our stale values cannot overwrite.
		tag, err := q.Exec(ctx, `UPDATE kyc_verifications
			SET verified_first_name = '', verified_last_name = '', verified_dob = '',
			    verified_first_name_cipher = COALESCE($2, verified_first_name_cipher),
			    verified_last_name_cipher = COALESCE($3, verified_last_name_cipher),
			    verified_dob_cipher = COALESCE($4, verified_dob_cipher),
			    updated_at = now()
			WHERE id = $1
			  AND verified_first_name = $5 AND verified_last_name = $6 AND verified_dob = $7
			  AND verified_first_name_cipher IS NULL AND verified_last_name_cipher IS NULL AND verified_dob_cipher IS NULL`,
			p.id, fc, lc, dc, p.first, p.last, p.dob)
		if err != nil {
			return done, database.MapError(err)
		}
		done += int(tag.RowsAffected())
	}
	return done, nil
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
