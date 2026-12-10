-- +goose Up
-- Security 2.0 Phase 11: durable sessions, account token versioning,
-- distributed login throttling, and protected one-time-token delivery.
--
-- Legacy-token handling (deployment note): access tokens
-- issued before this migration carry no session id / token version and
-- are REJECTED by the API after deployment (401). Clients recover by
-- presenting their still-valid refresh token, which transparently
-- creates the session row for its family and receives session-bound
-- tokens thereafter. No legacy access token is silently accepted.

-- Account-wide security version: bumped on password reset, suspension,
-- role change, and revoke-all. Access tokens embed the version at
-- issuance; a mismatch is rejected even before expiry.
ALTER TABLE users
    ADD COLUMN token_version bigint NOT NULL DEFAULT 1;

-- One row per login session. The session id IS the refresh-token family
-- id, so rotation, reuse detection, logout, and revocation all operate
-- on the same identifier. Revocation is a timestamp (never a delete), so
-- multi-instance checks stay consistent and history is auditable.
CREATE TABLE auth_sessions (
    id             uuid PRIMARY KEY,
    user_id        uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_version  bigint NOT NULL,
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_sessions_user_idx ON auth_sessions (user_id);
CREATE INDEX auth_sessions_live_idx ON auth_sessions (user_id)
    WHERE revoked_at IS NULL;

-- Per-account login throttling, keyed by SHA-256 of the normalized email
-- so raw addresses are not stored in the throttle table. Rows are
-- windowed (failures older than the window do not count) and locks are
-- time-boxed; a successful login clears the counter.
CREATE TABLE auth_login_attempts (
    email_hash       text PRIMARY KEY,
    failures         integer NOT NULL DEFAULT 0,
    window_started_at timestamptz NOT NULL DEFAULT now(),
    locked_until     timestamptz,
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- One-time tokens (verification/reset) are delivered from memory; only
-- an encrypted copy is persisted for retry delivery, and it is cleared
-- after successful send (see notification token delivery).
ALTER TABLE notifications
    ADD COLUMN token_ciphertext text;

-- +goose Down
ALTER TABLE notifications DROP COLUMN IF EXISTS token_ciphertext;
DROP TABLE IF EXISTS auth_login_attempts;
DROP INDEX IF EXISTS auth_sessions_live_idx;
DROP INDEX IF EXISTS auth_sessions_user_idx;
DROP TABLE IF EXISTS auth_sessions;
ALTER TABLE users DROP COLUMN IF EXISTS token_version;
