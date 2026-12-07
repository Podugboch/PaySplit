-- +goose Up
-- Phase 5/6 remediation (F4): evidence-based provider verification.
-- A bare boolean "verified" flag can no longer authorize routing. Every
-- verification is an immutable, scoped evidence record: provider +
-- environment + capability + method + result + evidence reference +
-- timestamp + optional expiry. Routing requires a passed, unexpired
-- 'transfer_initiation' record for the provider's actual environment.
-- Authentication evidence, sandbox evidence (for production), expired
-- evidence and failed latest evidence never authorize disbursements.

CREATE TABLE provider_verification_evidence (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider      text NOT NULL,
    environment   text NOT NULL CHECK (environment IN ('sandbox', 'production')),
    capability    text NOT NULL DEFAULT '',
    method        text NOT NULL DEFAULT '',
    result        text NOT NULL CHECK (result IN ('passed', 'failed')),
    evidence_ref  text NOT NULL DEFAULT '',
    verified_at   timestamptz NOT NULL,
    expires_at    timestamptz,
    actor         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (capability <> ''),
    CHECK (method <> ''),
    CHECK (evidence_ref <> '')
);

CREATE INDEX provider_verification_evidence_latest_idx
    ON provider_verification_evidence (provider, environment, capability, verified_at DESC);

CREATE TRIGGER provider_verification_evidence_immutable
    BEFORE UPDATE OR DELETE ON provider_verification_evidence
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- +goose Down
DROP TRIGGER IF EXISTS provider_verification_evidence_immutable ON provider_verification_evidence;
DROP INDEX IF EXISTS provider_verification_evidence_latest_idx;
DROP TABLE IF EXISTS provider_verification_evidence;
