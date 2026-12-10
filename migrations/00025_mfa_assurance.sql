-- +goose Up
-- Security 2.0 Phase 15: MFA factors, recovery codes, durable pre-auth
-- and operation-bound step-up challenges, session assurance.
-- Additive only. TOTP secrets are stored ONLY as Phase 12 field
-- ciphertexts (dedicated keyring, purpose mfa_totp, record=factor_id,
-- field=secret). Recovery codes are HMAC hashes only. WebAuthn public
-- keys are credential material (not secret) stored as opaque bytes.
-- Legacy sessions default to aal=1/amr='pwd' with NO strong auth time:
-- migration never silently upgrades legacy assurance (fail-closed
-- rollout; privileged users must re-login through MFA enrollment).

CREATE TABLE user_mfa_factors (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind             text NOT NULL CHECK (kind IN ('totp', 'webauthn')),
    label            text NOT NULL DEFAULT '',
    status           text NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending', 'active', 'revoked', 'expired', 'suspended')),

    secret_cipher    text NOT NULL DEFAULT '',
    credential_id    text NOT NULL DEFAULT '',
    public_key       bytea,
    sign_count       bigint NOT NULL DEFAULT 0,
    last_used_step   bigint NOT NULL DEFAULT 0,
    pending_expires_at timestamptz,
    verified_at      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_used_at     timestamptz,
    revoked_at       timestamptz
);
CREATE UNIQUE INDEX user_mfa_factors_cred_uidx
    ON user_mfa_factors (credential_id) WHERE credential_id <> '' AND status <> 'revoked';
CREATE INDEX user_mfa_factors_user_idx ON user_mfa_factors (user_id) WHERE status IN ('pending', 'active');

CREATE TABLE user_recovery_codes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz
);
CREATE INDEX user_recovery_codes_user_idx ON user_recovery_codes (user_id) WHERE used_at IS NULL;

-- Durable step-up challenges / evidence. A row is issued (pending),
-- completed by a factor ceremony (completed_at), then consumed exactly
-- once by the sensitive operation (evidence_consumed_at) inside the
-- operation's transaction. Binding columns make evidence useless for
-- any other user/session/operation/intent/policy.
CREATE TABLE stepup_challenges (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id            uuid NOT NULL,
    token_version         bigint NOT NULL DEFAULT 0,
    purpose               text NOT NULL,
    operation_type        text NOT NULL DEFAULT '',
    target_id             text NOT NULL DEFAULT '',
    operation_digest      text NOT NULL DEFAULT '',
    approval_intent_id    uuid,
    intent_hash           text NOT NULL DEFAULT '',
    required_aal          integer NOT NULL DEFAULT 2 CHECK (required_aal >= 1 AND required_aal <= 2),
    policy_version        integer NOT NULL DEFAULT 1,
    challenge_hash        text NOT NULL UNIQUE,
    strong_method         text NOT NULL DEFAULT '',
    strong_factor_id      uuid,
    expires_at            timestamptz NOT NULL,
    completed_at          timestamptz,
    evidence_consumed_at  timestamptz,
    consumed_at           timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX stepup_challenges_user_idx ON stepup_challenges (user_id, expires_at);
CREATE INDEX stepup_challenges_evidence_idx ON stepup_challenges (user_id, session_id, operation_digest)
    WHERE completed_at IS NOT NULL AND evidence_consumed_at IS NULL;

-- Multi-stage login: short-lived, single-use pre-authentication
-- challenges issued only after a successful password check for users
-- who must complete MFA (active factor holders) or privileged users
-- who must first enroll (purpose login_enroll). Also carries durable
-- WebAuthn ceremony session data (webauthn_session) so ceremonies
-- survive process restarts and work across API instances.
CREATE TABLE preauth_challenges (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose          text NOT NULL CHECK (purpose IN ('login', 'login_enroll', 'webauthn_register', 'webauthn_auth', 'webauthn_stepup')),
    session_id       uuid,
    policy_version   integer NOT NULL DEFAULT 1,
    challenge_hash   text NOT NULL UNIQUE,
    webauthn_session text NOT NULL DEFAULT '',
    expires_at       timestamptz NOT NULL,
    consumed_at      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX preauth_challenges_user_idx ON preauth_challenges (user_id, expires_at);

ALTER TABLE auth_sessions
    ADD COLUMN aal integer NOT NULL DEFAULT 1,
    ADD COLUMN amr text NOT NULL DEFAULT 'pwd',
    ADD COLUMN auth_time timestamptz,
    ADD COLUMN strong_auth_time timestamptz,
    ADD COLUMN strong_method text NOT NULL DEFAULT '',
    ADD COLUMN strong_factor_id uuid,
    ADD COLUMN assurance_policy_version integer NOT NULL DEFAULT 1;

ALTER TABLE approval_policies
    ADD COLUMN step_up_required boolean NOT NULL DEFAULT false;
-- Mandatory step-up is seeded ON for every Phase 14 policy in fresh
-- databases. Enforcement additionally requires the deployment master
-- switch (approvals.SetStepUpRequiredDefault, wired from
-- MFA_REQUIRED_FOR_PRIVILEGED, which production validation requires
-- to be true) so dev/test databases retain Phase 14 behaviour while
-- production cannot silently disable designated step-up.
UPDATE approval_policies SET step_up_required = true;

-- Provider-generation safety (R-44): outstanding generation-less
-- routing.enable approvals are safely expired at migration (never
-- fabricated a generation for). Security 2.0 has not been deployed,
-- so no legitimate generation-bound approvals can exist in the wild
-- yet; makers must create fresh generation-bound intents.
UPDATE approval_intents SET state = 'EXPIRED', updated_at = now()
WHERE operation_type = 'routing.enable'
  AND state IN ('PENDING', 'APPROVED')
  AND NOT (params ? 'generation');

-- Durable per-account MFA verification throttle (Phase 15 acceptance
-- R-46): keyed by user+bucket, never by challenge, so recreating a
-- challenge cannot reset it. Buckets: 'totp', 'recovery'.
CREATE TABLE mfa_attempts (
    user_id           uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    bucket            text NOT NULL CHECK (bucket IN ('totp', 'recovery')),
    failures          integer NOT NULL DEFAULT 0,
    window_started_at timestamptz NOT NULL DEFAULT now(),
    locked_until      timestamptz,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, bucket)
);

-- Privileged first-factor enrollment grants (R-45): separately
-- controlled, migrator-issued, single-use authorizations. Only the
-- SHA-256 hash of the raw grant token is stored; the raw token is
-- generated by the operator outside the database and never logged.
-- Issuance is a SECURITY DEFINER function executable ONLY by
-- paysplit_migrator; validation/consumption are definer functions
-- executable by the API role (which gets NO table DML on this table).
CREATE TABLE mfa_enrollment_grants (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose         text NOT NULL DEFAULT 'privileged_first_factor'
                    CHECK (purpose = 'privileged_first_factor'),
    privilege_class text NOT NULL DEFAULT 'privileged',
    policy_version  integer NOT NULL DEFAULT 1,
    token_hash      text NOT NULL UNIQUE,
    expires_at      timestamptz NOT NULL,
    consumed_at     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mfa_enrollment_grants_user_idx ON mfa_enrollment_grants (user_id, expires_at);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION issue_mfa_enrollment_grant(p_user_id uuid, p_token_hash text, p_privilege_class text DEFAULT 'privileged', p_ttl_minutes integer DEFAULT 15)
    RETURNS TABLE (grant_id uuid, expires_at timestamptz)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    IF p_token_hash IS NULL OR length(p_token_hash) <> 64 OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'token_hash must be lower-case hex sha256 (64 chars)';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.users WHERE id = p_user_id) THEN
        RAISE EXCEPTION 'user not found';
    END IF;
    RETURN QUERY
    INSERT INTO public.mfa_enrollment_grants (user_id, privilege_class, token_hash, expires_at)
    VALUES (p_user_id, COALESCE(NULLIF(p_privilege_class,''),'privileged'), p_token_hash,
            now() + make_interval(mins => GREATEST(1, LEAST(COALESCE(p_ttl_minutes,15), 60))))
    RETURNING id, mfa_enrollment_grants.expires_at;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION mfa_enrollment_grant_valid(p_token_hash text, p_user_id uuid)
    RETURNS boolean
    LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.mfa_enrollment_grants
        WHERE token_hash = p_token_hash AND user_id = p_user_id
          AND purpose = 'privileged_first_factor' AND policy_version = 1
          AND consumed_at IS NULL AND expires_at > now());
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION mfa_enrollment_grant_consume(p_token_hash text, p_user_id uuid)
    RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    n integer;
BEGIN
    UPDATE public.mfa_enrollment_grants SET consumed_at = now()
    WHERE token_hash = p_token_hash AND user_id = p_user_id
      AND purpose = 'privileged_first_factor' AND policy_version = 1
      AND consumed_at IS NULL AND expires_at > now();
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n = 1;
END;
$$;
-- +goose StatementEnd

-- Phase 15 least-privilege grants (Phase 12 pattern): the restricted
-- API role gets only the DML the MFA code paths need on the new
-- tables; the worker role gets nothing (workers never touch factors,
-- pre-auth challenges or step-up evidence). Guarded so fresh installs
-- without the roles still migrate.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON user_mfa_factors, stepup_challenges, preauth_challenges, mfa_attempts TO paysplit_app';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON user_recovery_codes TO paysplit_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION mfa_enrollment_grant_valid(text, uuid), mfa_enrollment_grant_consume(text, uuid) TO paysplit_app';
        EXECUTE 'REVOKE UPDATE (step_up_required) ON approval_policies FROM paysplit_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_worker') THEN
        EXECUTE 'REVOKE ALL ON user_mfa_factors, user_recovery_codes, stepup_challenges, preauth_challenges, mfa_attempts, mfa_enrollment_grants FROM paysplit_worker';
        EXECUTE 'REVOKE UPDATE (step_up_required) ON approval_policies FROM paysplit_worker';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_migrator') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION issue_mfa_enrollment_grant(uuid, text, text, integer) TO paysplit_migrator';
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Rollback WARNING (documented downgrade): dropping this migration
-- removes MFA enforcement data. Rolling back must NOT silently restore
-- unrestricted privileged execution: after rollback, privileged
-- sessions must be re-authenticated under whatever remains enforced,
-- and operators must re-enable Phase 15 (factors are lost with the
-- tables). Never roll back in production without a compensating
-- privileged-access freeze.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'REVOKE ALL ON user_mfa_factors, user_recovery_codes, stepup_challenges, preauth_challenges, mfa_attempts, mfa_enrollment_grants FROM paysplit_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION mfa_enrollment_grant_valid(text, uuid), mfa_enrollment_grant_consume(text, uuid) FROM paysplit_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_migrator') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION issue_mfa_enrollment_grant(uuid, text, text, integer) FROM paysplit_migrator';
    END IF;
END $$;
-- +goose StatementEnd
DROP FUNCTION IF EXISTS mfa_enrollment_grant_consume(text, uuid);
DROP FUNCTION IF EXISTS mfa_enrollment_grant_valid(text, uuid);
DROP FUNCTION IF EXISTS issue_mfa_enrollment_grant(uuid, text, text, integer);
DROP INDEX IF EXISTS mfa_enrollment_grants_user_idx;
DROP TABLE IF EXISTS mfa_enrollment_grants;
DROP TABLE IF EXISTS mfa_attempts;
ALTER TABLE approval_policies DROP COLUMN IF EXISTS step_up_required;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS assurance_policy_version;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS strong_factor_id;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS strong_method;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS strong_auth_time;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS auth_time;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS amr;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS aal;
DROP INDEX IF EXISTS preauth_challenges_user_idx;
DROP TABLE IF EXISTS preauth_challenges;
DROP INDEX IF EXISTS stepup_challenges_evidence_idx;
DROP INDEX IF EXISTS stepup_challenges_user_idx;
DROP TABLE IF EXISTS stepup_challenges;
DROP INDEX IF EXISTS user_recovery_codes_user_idx;
DROP TABLE IF EXISTS user_recovery_codes;
DROP INDEX IF EXISTS user_mfa_factors_user_idx;
DROP INDEX IF EXISTS user_mfa_factors_cred_uidx;
DROP TABLE IF EXISTS user_mfa_factors;
