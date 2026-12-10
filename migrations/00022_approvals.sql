-- +goose Up
-- Security 2.0 Phase 14: maker-checker approvals.
--
-- Policies are seeded, DB-authoritative rows. Intents are immutable
-- (parameters/hash never UPDATE — enforced by trigger). Decisions are
-- append-only. Execution claims flip state under row lock; consumption
-- is single-use by construction (state transitions are one-way).

CREATE TABLE approval_policies (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_type   text NOT NULL UNIQUE,
    maker_permission text NOT NULL,
    checker_permission text NOT NULL,
    quorum           integer NOT NULL DEFAULT 1 CHECK (quorum >= 1 AND quorum <= 5),
    ttl_minutes      integer NOT NULL CHECK (ttl_minutes > 0),
    policy_version   integer NOT NULL DEFAULT 1,
    active           boolean NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- Distinct propose/decide permissions (acceptance §3 of Phase 14 review):
-- maker-only and checker-only authority are independently assignable.
INSERT INTO approval_policies (operation_type, maker_permission, checker_permission, quorum, ttl_minutes) VALUES
 ('salary.resume',        'salary:resume:propose',        'salary:resume:decide',        1, 30),
 ('routing.verify',       'routing:verify:propose',       'routing:verify:decide',       1, 30),
 ('routing.enable',       'routing:control:propose',      'routing:control:decide',      1, 30),
 ('routing.funding',      'routing:funding:propose','routing:funding:decide', 1, 30),
 ('discrepancy.resolve',  'discrepancies:resolve:propose','discrepancies:resolve:decide', 1, 30),
 ('job.requeue',          'jobs:requeue:propose',         'jobs:requeue:decide',         1, 30),
 ('webhook.replay',       'webhooks:replay:propose',      'webhooks:replay:decide',      1, 30),
 ('rbac.assign.privileged','roles:assign:propose',        'roles:assign:decide',         1, 30),
 ('payout.retry.highrisk','payout:retry:propose',  'payout:retry:decide', 1, 15);

CREATE TABLE approval_intents (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_type    text NOT NULL,
    policy_version    integer NOT NULL,
    maker_id          uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    maker_session_id  uuid,
    target_type       text NOT NULL DEFAULT '',
    target_id         text NOT NULL DEFAULT '',
    params            jsonb NOT NULL DEFAULT '{}'::jsonb,
    amount_kobo       bigint,
    currency          text NOT NULL DEFAULT 'NGN',
    destination_ref   text NOT NULL DEFAULT '',
    reason            text NOT NULL DEFAULT '',
    intent_hash       text NOT NULL UNIQUE,
    idempotency_key   text NOT NULL,
    state             text NOT NULL DEFAULT 'PENDING'
                      CHECK (state IN ('PENDING','APPROVED','REJECTED','EXPIRED','CANCELLED','EXECUTING','EXECUTED','FAILED','AMBIGUOUS')),
    expires_at        timestamptz NOT NULL,
    consumed_at       timestamptz,
    execution_ref     text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (maker_id, operation_type, idempotency_key)
);
CREATE INDEX approval_intents_expiry_idx ON approval_intents (expires_at) WHERE state = 'PENDING';
CREATE INDEX approval_intents_state_idx ON approval_intents (state, created_at DESC);

CREATE TABLE approval_decisions (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    intent_id     uuid NOT NULL REFERENCES approval_intents (id) ON DELETE RESTRICT,
    checker_id    uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    checker_session_id uuid,
    decision      text NOT NULL CHECK (decision IN ('approved','rejected')),
    reason        text NOT NULL DEFAULT '',
    decided_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intent_id, checker_id)
);
CREATE INDEX approval_decisions_intent_idx ON approval_decisions (intent_id);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION forbid_intent_mutation() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    -- Immutable fields: any change attempt (outside the state machine's
    -- own function-driven writes, which never touch these columns) fails.
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'table % is append-only in Phase 14: DELETE is not permitted', TG_TABLE_NAME
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.operation_type IS DISTINCT FROM OLD.operation_type
       OR NEW.maker_id IS DISTINCT FROM OLD.maker_id
       OR NEW.params IS DISTINCT FROM OLD.params
       OR NEW.intent_hash IS DISTINCT FROM OLD.intent_hash
       OR NEW.amount_kobo IS DISTINCT FROM OLD.amount_kobo
       OR NEW.destination_ref IS DISTINCT FROM OLD.destination_ref
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
       OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key THEN
        RAISE EXCEPTION 'approval intent % is immutable', TG_TABLE_NAME USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER approval_intents_immutable
    BEFORE UPDATE OR DELETE ON approval_intents
    FOR EACH ROW EXECUTE FUNCTION forbid_intent_mutation();

CREATE TRIGGER approval_decisions_immutable
    BEFORE UPDATE OR DELETE ON approval_decisions
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- +goose Down
DROP TRIGGER IF EXISTS approval_decisions_immutable ON approval_decisions;
DROP TRIGGER IF EXISTS approval_intents_immutable ON approval_intents;
DROP FUNCTION IF EXISTS forbid_intent_mutation();
DROP INDEX IF EXISTS approval_decisions_intent_idx;
DROP INDEX IF EXISTS approval_intents_state_idx;
DROP INDEX IF EXISTS approval_intents_expiry_idx;
DROP TABLE IF EXISTS approval_decisions;
DROP TABLE IF EXISTS approval_intents;
DROP TABLE IF EXISTS approval_policies;
