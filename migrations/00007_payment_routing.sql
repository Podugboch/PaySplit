-- +goose Up
-- Phase 6: intelligent payment routing and safe automatic provider failover.
-- Additive only. Historical intents, attempts, ledger entries and audit
-- events are preserved. Routing decisions and funding reservations are
-- persisted BEFORE external financial calls (same transaction as the
-- attempt). A partial unique index prevents two simultaneously active
-- (submitted/processing/unknown) attempts for one intent.
-- Preflight for existing databases: resolve any intent that already has
-- more than one active attempt before applying this migration.

-- --- Routing decisions (immutable audit trail) ---------------------------
CREATE TABLE routing_decisions (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    intent_id               uuid NOT NULL REFERENCES payment_intents (id) ON DELETE RESTRICT,
    attempt_id              uuid REFERENCES payment_attempts (id) ON DELETE RESTRICT,
    original_provider       text NOT NULL,
    selected_provider       text,
    decision                text NOT NULL CHECK (decision IN ('selected', 'failover', 'failback', 'no_provider')),
    reason                  text NOT NULL,
    failure_classification  text,
    eligibility             jsonb NOT NULL DEFAULT '[]'::jsonb,
    funding_decision        text,
    previous_attempt_state  text,
    actor                   text NOT NULL DEFAULT 'worker',
    created_at              timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX routing_decisions_intent_idx ON routing_decisions (intent_id, created_at DESC);
CREATE INDEX routing_decisions_failover_idx ON routing_decisions (created_at DESC) WHERE decision = 'failover';
CREATE TRIGGER routing_decisions_immutable
    BEFORE UPDATE OR DELETE ON routing_decisions
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- --- Provider funding snapshots ------------------------------------------
-- Authoritative observations only (administrator-recorded from the
-- provider dashboard/reconciliation). PaySplit invents no balance endpoint.
CREATE TABLE provider_funding_snapshots (
    id              bigserial PRIMARY KEY,
    provider        text NOT NULL,
    currency        text NOT NULL DEFAULT 'NGN',
    available_kobo  bigint,
    fee_kobo        bigint NOT NULL DEFAULT 0,
    status          text NOT NULL DEFAULT 'unknown'
                    CHECK (status IN ('unknown', 'verified')),
    verified_at     timestamptz,
    source          text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX provider_funding_snapshots_latest_idx
    ON provider_funding_snapshots (provider, currency, created_at DESC);

-- --- Provider funding reservations ---------------------------------------
CREATE TABLE provider_funding_reservations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider    text NOT NULL,
    intent_id   uuid NOT NULL REFERENCES payment_intents (id) ON DELETE RESTRICT,
    attempt_id  uuid REFERENCES payment_attempts (id) ON DELETE RESTRICT,
    amount_kobo bigint NOT NULL CHECK (amount_kobo > 0),
    fee_kobo    bigint NOT NULL DEFAULT 0 CHECK (fee_kobo >= 0),
    currency    text NOT NULL DEFAULT 'NGN',
    status      text NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'released', 'consumed')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz
);
CREATE INDEX provider_funding_reservations_provider_idx
    ON provider_funding_reservations (provider, currency, status);
-- At most one active reservation per attempt: concurrent workers cannot
-- allocate the same attempt's funds twice.
CREATE UNIQUE INDEX provider_funding_reservations_one_active_uidx
    ON provider_funding_reservations (attempt_id)
    WHERE status = 'active' AND attempt_id IS NOT NULL;

-- --- Provider operational status (admin-controlled) -----------------------
CREATE TABLE provider_routing_status (
    provider        text PRIMARY KEY,
    admin_disabled  boolean NOT NULL DEFAULT false,
    verified        boolean NOT NULL DEFAULT false,
    disabled_reason text,
    updated_by      text,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- --- Provider-specific beneficiary mappings -------------------------------
-- A Paystack recipient code is never valid for Monnify and vice versa.
-- The bank code is stored for compatibility checks; account numbers stay
-- on the existing beneficiaries row and are never copied here.
CREATE TABLE beneficiary_provider_mappings (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    beneficiary_id  uuid NOT NULL REFERENCES beneficiaries (id) ON DELETE RESTRICT,
    provider        text NOT NULL,
    bank_code       text NOT NULL,
    status          text NOT NULL DEFAULT 'unverified'
                    CHECK (status IN ('unverified', 'verified')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (beneficiary_id, provider)
);

-- --- Attempts: pre-submission state + outcome classification --------------
ALTER TABLE payment_attempts DROP CONSTRAINT IF EXISTS payment_attempts_state_check;
ALTER TABLE payment_attempts ADD CONSTRAINT payment_attempts_state_check
    CHECK (state IN ('submitted', 'processing', 'unknown', 'succeeded', 'failed',
                     'reversed', 'rejected_before_submission'));
ALTER TABLE payment_attempts ADD COLUMN outcome_classification text;

-- At most one active financial submission per intent, enforced by the
-- database even across workers and processes.
CREATE UNIQUE INDEX payment_attempts_one_active_uidx
    ON payment_attempts (intent_id)
    WHERE state IN ('submitted', 'processing', 'unknown');

-- +goose Down
DROP INDEX IF EXISTS payment_attempts_one_active_uidx;
ALTER TABLE payment_attempts DROP COLUMN IF EXISTS outcome_classification;
ALTER TABLE payment_attempts DROP CONSTRAINT IF EXISTS payment_attempts_state_check;
ALTER TABLE payment_attempts ADD CONSTRAINT payment_attempts_state_check
    CHECK (state IN ('submitted', 'processing', 'unknown', 'succeeded', 'failed', 'reversed'));
DROP TABLE IF EXISTS beneficiary_provider_mappings;
DROP TABLE IF EXISTS provider_routing_status;
DROP INDEX IF EXISTS provider_funding_reservations_one_active_uidx;
DROP INDEX IF EXISTS provider_funding_reservations_provider_idx;
DROP TABLE IF EXISTS provider_funding_reservations;
DROP INDEX IF EXISTS provider_funding_snapshots_latest_idx;
DROP TABLE IF EXISTS provider_funding_snapshots;
DROP TRIGGER IF EXISTS routing_decisions_immutable ON routing_decisions;
DROP INDEX IF EXISTS routing_decisions_failover_idx;
DROP INDEX IF EXISTS routing_decisions_intent_idx;
DROP TABLE IF EXISTS routing_decisions;
