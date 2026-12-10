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

// CreateOneTimeToken stores a hashed single-use token, superseding every
// still-outstanding token for the same user and purpose: issuing a
// replacement invalidates its predecessors atomically in the caller's tx.
func (r *Repository) CreateOneTimeToken(ctx context.Context, q database.Querier, userID uuid.UUID, purpose, hash string, expiresAt time.Time) error {
	if _, err := q.Exec(ctx, `UPDATE auth_one_time_tokens SET used_at = now()
		WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL`, userID, purpose); err != nil {
		return database.MapError(err)
	}
	_, err := q.Exec(ctx, `INSERT INTO auth_one_time_tokens (user_id, purpose, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)`, userID, purpose, hash, expiresAt)
	return database.MapError(err)
}

// --- Durable sessions (Phase 11) ---
//
// A session row shares its id with the refresh-token family. Access
// tokens embed the session id + account token version; middleware
// re-checks both against these rows on every request.

// CreateSession inserts a live session for a new login family, bound to
// the current recovery epoch (Phase 20): a later restore-promotion bumps
// the epoch and this session can never authenticate again.
func (r *Repository) CreateSession(ctx context.Context, q database.Querier, id, userID uuid.UUID, tokenVersion int64, expiresAt time.Time) error {
	_, err := q.Exec(ctx, `INSERT INTO auth_sessions (id, user_id, token_version, expires_at, recovery_epoch)
		VALUES ($1, $2, $3, $4, COALESCE((SELECT epoch FROM recovery_state WHERE id = true), 0))
		ON CONFLICT (id) DO NOTHING`, id, userID, tokenVersion, expiresAt)
	return database.MapError(err)
}

// GetSessionForUpdate locks a session row (creates none) and also returns
// its recovery-epoch binding plus the current epoch (Phase 20).
func (r *Repository) GetSessionForUpdate(ctx context.Context, q database.Querier, id uuid.UUID) (tokenVersion int64, expiresAt time.Time, revokedAt *time.Time, sessionEpoch, currentEpoch int64, epochFound bool, err error) {
	var cur *int64
	err = q.QueryRow(ctx, `SELECT s.token_version, s.expires_at, s.revoked_at, s.recovery_epoch, rs.epoch
		FROM auth_sessions s LEFT JOIN recovery_state rs ON rs.id = true
		WHERE s.id = $1 FOR UPDATE OF s`, id).
		Scan(&tokenVersion, &expiresAt, &revokedAt, &sessionEpoch, &cur)
	if cur != nil {
		epochFound = true
		currentEpoch = *cur
	}
	err = database.MapError(err)
	return tokenVersion, expiresAt, revokedAt, sessionEpoch, currentEpoch, epochFound, err
}

// TouchSession slides session expiry on refresh rotation.
func (r *Repository) TouchSession(ctx context.Context, q database.Querier, id uuid.UUID, expiresAt time.Time) error {
	_, err := q.Exec(ctx, `UPDATE auth_sessions SET expires_at = $2, updated_at = now()
		WHERE id = $1 AND revoked_at IS NULL`, id, expiresAt)
	return database.MapError(err)
}

// RevokeSession revokes one session (logout / reuse detection).
func (r *Repository) RevokeSession(ctx context.Context, q database.Querier, id uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE auth_sessions SET revoked_at = now(), updated_at = now()
		WHERE id = $1 AND revoked_at IS NULL`, id)
	return database.MapError(err)
}

// RevokeAllSessionsForUser revokes every live session of a user.
func (r *Repository) RevokeAllSessionsForUser(ctx context.Context, q database.Querier, userID uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE auth_sessions SET revoked_at = now(), updated_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return database.MapError(err)
}

// SessionState is the authoritative per-request session check result.
type SessionState struct {
	Role         string
	Status       string
	TokenVersion int64
	Revoked      bool
	Expired      bool
	// Phase 15 assurance (authoritative; defaults aal=1 for legacy).
	AAL                int
	AMR                string
	AuthTime           *time.Time
	StrongAuthTime     *time.Time
	StrongMethod       string
	AssurancePolicyVer int
	// Phase 20 recovery epoch binding.
	RecoveryEpoch   int64
	CurrentEpoch    int64
	EpochStateFound bool
}

// GetSessionState loads session + user security state in one row for
// middleware validation. Returns ErrNotFound (mapped) when absent.
func (r *Repository) GetSessionState(ctx context.Context, q database.Querier, sessionID, userID uuid.UUID) (*SessionState, error) {
	var st SessionState
	var revokedAt *time.Time
	var expiresAt time.Time
	var curEpoch *int64
	err := q.QueryRow(ctx, `SELECT u.role, u.status, u.token_version, s.revoked_at, s.expires_at,
		s.aal, s.amr, s.auth_time, s.strong_auth_time, s.strong_method, s.assurance_policy_version,
		s.recovery_epoch, rs.epoch
		FROM auth_sessions s JOIN users u ON u.id = s.user_id
		LEFT JOIN recovery_state rs ON rs.id = true
		WHERE s.id = $1 AND s.user_id = $2`, sessionID, userID).
		Scan(&st.Role, &st.Status, &st.TokenVersion, &revokedAt, &expiresAt,
			&st.AAL, &st.AMR, &st.AuthTime, &st.StrongAuthTime, &st.StrongMethod, &st.AssurancePolicyVer,
			&st.RecoveryEpoch, &curEpoch)
	if err != nil {
		return nil, database.MapError(err)
	}
	st.Revoked = revokedAt != nil
	st.Expired = time.Now().After(expiresAt)
	if curEpoch != nil {
		st.EpochStateFound = true
		st.CurrentEpoch = *curEpoch
	}
	return &st, nil
}

// --- Per-account login throttling (Phase 11) ---

// LoginThrottle is the per-account failed-login state.
type LoginThrottle struct {
	Failures        int
	WindowStartedAt time.Time
	LockedUntil     *time.Time
}

// GetLoginThrottle loads throttle state by email hash (no row = clean).
func (r *Repository) GetLoginThrottle(ctx context.Context, q database.Querier, emailHash string) (*LoginThrottle, error) {
	var t LoginThrottle
	err := q.QueryRow(ctx, `SELECT failures, window_started_at, locked_until
		FROM auth_login_attempts WHERE email_hash = $1`, emailHash).Scan(&t.Failures, &t.WindowStartedAt, &t.LockedUntil)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &t, nil
}

// RecordLoginFailure atomically increments the counter within its window
// (resetting an expired window) and sets locked_until once maxFailures is
// reached. Attempts while locked do not extend the lock.
func (r *Repository) RecordLoginFailure(ctx context.Context, q database.Querier, emailHash string, now time.Time, window time.Duration, maxFailures int, lockDuration time.Duration) (int, *time.Time, error) {
	var failures int
	var lockedUntil *time.Time
	err := q.QueryRow(ctx, `INSERT INTO auth_login_attempts (email_hash, failures, window_started_at, locked_until, updated_at)
		VALUES ($1, 1, $2, NULL, $2)
		ON CONFLICT (email_hash) DO UPDATE SET
			failures = CASE WHEN auth_login_attempts.window_started_at < $2 - $3::interval THEN 1 ELSE auth_login_attempts.failures + 1 END,
			window_started_at = CASE WHEN auth_login_attempts.window_started_at < $2 - $3::interval THEN $2 ELSE auth_login_attempts.window_started_at END,
			locked_until = CASE
				WHEN auth_login_attempts.locked_until IS NOT NULL AND auth_login_attempts.locked_until > $2 THEN auth_login_attempts.locked_until
				WHEN (CASE WHEN auth_login_attempts.window_started_at < $2 - $3::interval THEN 1 ELSE auth_login_attempts.failures + 1 END) >= $4 THEN $2 + $5::interval
				ELSE auth_login_attempts.locked_until END,
			updated_at = $2
		RETURNING failures, locked_until`, emailHash, now, window, maxFailures, lockDuration).
		Scan(&failures, &lockedUntil)
	if err != nil {
		return failures, lockedUntil, database.MapError(err)
	}
	// Opportunistic bounded-growth cleanup: rows whose window and lock
	// have both expired are deleted on the write path (best effort).
	_, _ = q.Exec(ctx, `DELETE FROM auth_login_attempts
		WHERE updated_at < $1 - $2::interval - $3::interval`, now, window, lockDuration)
	return failures, lockedUntil, nil
}

// ResetLoginFailures clears throttle state after a successful login.
func (r *Repository) ResetLoginFailures(ctx context.Context, q database.Querier, emailHash string) error {
	_, err := q.Exec(ctx, `DELETE FROM auth_login_attempts WHERE email_hash = $1`, emailHash)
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
