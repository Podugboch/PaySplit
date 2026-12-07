-- +goose Up
-- Canonical payment intent/attempt model (Phase 1 financial safety).
-- The intent is the single source of truth for a payout's provider outcome;
-- the payouts row stays as the user-facing projection for backward
-- compatibility. Attempts are append-only history: one row per provider call.
-- State transitions are recorded in payment_intent_events, which is immutable.

CREATE TABLE payment_intents (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    payout_id          uuid UNIQUE REFERENCES payouts (id) ON DELETE RESTRICT,
    kind               text NOT NULL DEFAULT 'payout' CHECK (kind IN ('payout', 'deposit')),
    state              text NOT NULL DEFAULT 'created'
                       CHECK (state IN ('created', 'submitted', 'processing', 'unknown',
                                        'succeeded', 'failed', 'reversed')),
    amount_kobo        bigint NOT NULL CHECK (amount_kobo > 0),
    provider           text,
    provider_reference text,
    current_attempt_id uuid,
    last_error         text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    resolved_at        timestamptz
);

-- A provider reference identifies at most one intent. The index is partial
-- because a retry clears the active reference while attempts keep history.
CREATE UNIQUE INDEX payment_intents_provider_ref_uidx
    ON payment_intents (provider, provider_reference)
    WHERE provider_reference IS NOT NULL;
CREATE INDEX payment_intents_state_idx ON payment_intents (state, updated_at)
    WHERE state IN ('submitted', 'processing', 'unknown');

CREATE TABLE payment_attempts (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    intent_id          uuid NOT NULL REFERENCES payment_intents (id) ON DELETE RESTRICT,
    attempt_no         integer NOT NULL CHECK (attempt_no > 0),
    provider           text NOT NULL,
    provider_reference text NOT NULL,
    state              text NOT NULL DEFAULT 'submitted'
                       CHECK (state IN ('submitted', 'processing', 'unknown',
                                        'succeeded', 'failed', 'reversed')),
    provider_status    text,
    error_class        text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intent_id, attempt_no)
);
CREATE INDEX payment_attempts_reference_idx ON payment_attempts (provider, provider_reference);

CREATE TABLE payment_intent_events (
    id         bigserial PRIMARY KEY,
    intent_id  uuid NOT NULL REFERENCES payment_intents (id) ON DELETE RESTRICT,
    attempt_id uuid REFERENCES payment_attempts (id) ON DELETE RESTRICT,
    from_state text,
    to_state   text NOT NULL,
    actor      text NOT NULL CHECK (actor IN ('worker', 'webhook', 'reconciliation', 'admin', 'system')),
    detail     text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX payment_intent_events_intent_idx ON payment_intent_events (intent_id, created_at);

CREATE TRIGGER payment_intent_events_immutable
    BEFORE UPDATE OR DELETE ON payment_intent_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- Link the user-facing payout projection to its intent. Existing rows stay
-- NULL and are adopted lazily by the payout service without rewriting history.
ALTER TABLE payouts ADD COLUMN intent_id uuid REFERENCES payment_intents (id);

-- +goose Down
ALTER TABLE payouts DROP COLUMN IF EXISTS intent_id;
DROP TRIGGER IF EXISTS payment_intent_events_immutable ON payment_intent_events;
DROP TABLE IF EXISTS payment_intent_events;
DROP TABLE IF EXISTS payment_attempts;
DROP TABLE IF EXISTS payment_intents;
