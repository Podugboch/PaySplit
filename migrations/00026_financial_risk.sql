-- +goose Up
-- Security 2.0 Phase 16: deterministic financial risk engine.
-- Additive only. Versioned risk policies (observe/enforce), immutable
-- risk assessments + append-only events, durable velocity reservations,
-- recognized devices, independent risk reviews, and beneficiary
-- destination versioning/digest. NO production thresholds are seeded:
-- the only seeded policy is an explicitly-labelled dev-observe fixture
-- with zero cooling and unreachable budgets (advisory only). Enforce
-- fixtures in tests are synthetic and labelled dev-*/test-*; the engine
-- refuses to enforce any policy whose name carries those prefixes
-- outside... (enforcement of dev/test-labelled policies is permitted
-- ONLY because the engine treats mode='observe' dev policies as
-- advisory and test fixtures insert rows directly as the DB owner;
-- production config must never carry enforce dev-* rows — the engine
-- fails closed (BLOCK) on enforce dev-* policies in every environment,
-- so a dev fixture can never silently become a production control).

CREATE TABLE risk_policies (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    version        integer NOT NULL UNIQUE,
    name           text NOT NULL,
    mode           text NOT NULL CHECK (mode IN ('observe', 'enforce', 'disabled')),
    active         boolean NOT NULL DEFAULT false,
    created_by     uuid REFERENCES users (id) ON DELETE SET NULL,
    approved_by    uuid REFERENCES users (id) ON DELETE SET NULL,
    approval_intent_id uuid,
    effective_from timestamptz NOT NULL DEFAULT now(),
    effective_to   timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX risk_policies_one_active_uidx
    ON risk_policies ((true)) WHERE active;

-- Rule thresholds are immutable once a policy row exists: corrections
-- are a new policy version (activation is a separate, column-restricted
-- UPDATE of active/effective windows only).
CREATE TABLE risk_policy_rules (
    policy_id       uuid NOT NULL REFERENCES risk_policies (id) ON DELETE RESTRICT,
    rule_id         text NOT NULL,
    scope           text NOT NULL DEFAULT '',
    comparator      text NOT NULL DEFAULT 'gt',
    threshold_count bigint NOT NULL DEFAULT 0,
    threshold_kobo  bigint NOT NULL DEFAULT 0,
    window_seconds  integer NOT NULL DEFAULT 86400 CHECK (window_seconds >= 0),
    on_exceed       text NOT NULL DEFAULT 'HOLD'
                    CHECK (on_exceed IN ('HOLD', 'BLOCK', 'REQUIRE_STEP_UP', 'REQUIRE_INDEPENDENT_REVIEW')),
    cooling_minutes integer NOT NULL DEFAULT 0 CHECK (cooling_minutes >= 0),
    params          jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (policy_id, rule_id, scope)
);
CREATE TRIGGER risk_policy_rules_immutable
    BEFORE UPDATE OR DELETE ON risk_policy_rules
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- Activation guard: ordinary runtime roles can never INSERT an active
-- policy directly (drafts only); activation flips `active` under the
-- column-restricted grant and requires the approval intent recorded by
-- the service. Owner/migrator provisioning (tests, ops seeding) is
-- unaffected and remains the documented residual (R-51 class).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION risk_policy_no_direct_activation() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF TG_OP = 'INSERT' AND NEW.active
       AND current_user NOT IN ('paysplit_migrator', 'postgres') THEN
        -- current_user is the effective role; superusers/owners bypass
        -- in disposable/test provisioning only.
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = current_user AND rolsuper) THEN
            RAISE EXCEPTION 'risk_policies: runtime roles may only insert drafts; activation requires the approval-gated path'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER risk_policies_activation_guard
    BEFORE INSERT ON risk_policies
    FOR EACH ROW EXECUTE FUNCTION risk_policy_no_direct_activation();

INSERT INTO risk_policies (version, name, mode, active) VALUES (1, 'dev-observe-v1', 'observe', true);
INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params)
SELECT id, 'velocity_user_amount', 'user_total', 'gt', 0, 9007199254740991, 86400, 'HOLD', 0, '{"synthetic_dev_fixture":true}'::jsonb FROM risk_policies WHERE name = 'dev-observe-v1';
INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params)
SELECT id, 'velocity_user_count', 'user_total', 'gt', 9007199254740991, 0, 86400, 'HOLD', 0, '{"synthetic_dev_fixture":true}'::jsonb FROM risk_policies WHERE name = 'dev-observe-v1';
INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params)
SELECT id, 'new_beneficiary_cooling', '', 'lt', 0, 0, 0, 'HOLD', 0, '{"synthetic_dev_fixture":true,"stepup_satisfies_cooling":false}'::jsonb FROM risk_policies WHERE name = 'dev-observe-v1';
INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params)
SELECT id, 'destination_change_cooling', '', 'lt', 0, 0, 0, 'HOLD', 0, '{"synthetic_dev_fixture":true,"stepup_satisfies_cooling":false}'::jsonb FROM risk_policies WHERE name = 'dev-observe-v1';
INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params)
SELECT id, 'recent_recovery_stepup', '', 'gt', 0, 0, 604800, 'REQUIRE_STEP_UP', 0, '{"synthetic_dev_fixture":true}'::jsonb FROM risk_policies WHERE name = 'dev-observe-v1';

CREATE TABLE risk_assessments (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_type        text NOT NULL,
    operation_id          text NOT NULL DEFAULT '',
    operation_instance    text NOT NULL DEFAULT '',
    actor_id              uuid REFERENCES users (id) ON DELETE SET NULL,
    session_id            uuid,
    user_id               uuid REFERENCES users (id) ON DELETE RESTRICT,
    wallet_id             uuid,
    beneficiary_id        uuid,
    beneficiary_version   integer NOT NULL DEFAULT 0,
    destination_digest    text NOT NULL DEFAULT '',
    canonical_digest      text NOT NULL,
    stepup_digest         text NOT NULL DEFAULT '',
    policy_id             uuid REFERENCES risk_policies (id) ON DELETE RESTRICT,
    policy_version        integer NOT NULL DEFAULT 0,
    policy_mode           text NOT NULL DEFAULT '',
    signal_snapshot       jsonb NOT NULL DEFAULT '{}'::jsonb,
    rule_outcomes         jsonb NOT NULL DEFAULT '{}'::jsonb,
    decision              text NOT NULL CHECK (decision IN ('ALLOW_SUBJECT_TO_POLICY','REQUIRE_STEP_UP','REQUIRE_INDEPENDENT_REVIEW','HOLD','BLOCK')),
    effective_decision    text NOT NULL CHECK (effective_decision IN ('ALLOW_SUBJECT_TO_POLICY','REQUIRE_STEP_UP','REQUIRE_INDEPENDENT_REVIEW','HOLD','BLOCK')),
    reason_codes          jsonb NOT NULL DEFAULT '[]'::jsonb,
    required_controls     jsonb NOT NULL DEFAULT '[]'::jsonb,
    review_status         text NOT NULL DEFAULT 'none' CHECK (review_status IN ('none','pending','approved','rejected')),
    execution_link        text NOT NULL DEFAULT '',
    created_at            timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL
);
CREATE INDEX risk_assessments_op_idx ON risk_assessments (operation_type, operation_instance, created_at DESC);
CREATE INDEX risk_assessments_actor_idx ON risk_assessments (user_id, created_at DESC);
CREATE INDEX risk_assessments_digest_idx ON risk_assessments (canonical_digest, created_at DESC);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION risk_assessment_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'risk_assessments is append-only: DELETE not permitted' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.operation_type IS DISTINCT FROM OLD.operation_type
       OR NEW.operation_instance IS DISTINCT FROM OLD.operation_instance
       OR NEW.actor_id IS DISTINCT FROM OLD.actor_id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.beneficiary_id IS DISTINCT FROM OLD.beneficiary_id
       OR NEW.beneficiary_version IS DISTINCT FROM OLD.beneficiary_version
       OR NEW.destination_digest IS DISTINCT FROM OLD.destination_digest
       OR NEW.canonical_digest IS DISTINCT FROM OLD.canonical_digest
       OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
       OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
       OR NEW.signal_snapshot IS DISTINCT FROM OLD.signal_snapshot
       OR NEW.rule_outcomes IS DISTINCT FROM OLD.rule_outcomes
       OR NEW.decision IS DISTINCT FROM OLD.decision
       OR NEW.effective_decision IS DISTINCT FROM OLD.effective_decision
       OR NEW.reason_codes IS DISTINCT FROM OLD.reason_codes
       OR NEW.required_controls IS DISTINCT FROM OLD.required_controls THEN
        RAISE EXCEPTION 'risk_assessments decision evidence is immutable' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER risk_assessments_immutable
    BEFORE UPDATE OR DELETE ON risk_assessments
    FOR EACH ROW EXECUTE FUNCTION risk_assessment_immutable();

CREATE TABLE risk_assessment_events (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id uuid NOT NULL REFERENCES risk_assessments (id) ON DELETE RESTRICT,
    event_type    text NOT NULL,
    actor_id      uuid REFERENCES users (id) ON DELETE SET NULL,
    reason        text NOT NULL DEFAULT '',
    metadata      jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX risk_assessment_events_idx ON risk_assessment_events (assessment_id, created_at);
CREATE TRIGGER risk_assessment_events_immutable
    BEFORE UPDATE OR DELETE ON risk_assessment_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

CREATE TABLE velocity_reservations (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    wallet_id          uuid,
    beneficiary_id     uuid,
    destination_digest text NOT NULL DEFAULT '',
    scope_key          text NOT NULL,
    operation_type     text NOT NULL DEFAULT '',
    operation_id       text NOT NULL DEFAULT '',
    operation_instance text NOT NULL,
    assessment_id      uuid REFERENCES risk_assessments (id) ON DELETE RESTRICT,
    amount_kobo        bigint NOT NULL CHECK (amount_kobo >= 0),
    item_count         integer NOT NULL DEFAULT 1 CHECK (item_count >= 0),
    state              text NOT NULL DEFAULT 'reserved'
                       CHECK (state IN ('reserved','consumed','released','expired')),
    created_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL
);
CREATE UNIQUE INDEX velocity_reservations_live_uidx
    ON velocity_reservations (operation_instance, scope_key)
    WHERE state IN ('reserved','consumed');
CREATE INDEX velocity_reservations_scope_idx
    ON velocity_reservations (scope_key, user_id, created_at DESC) WHERE state IN ('reserved','consumed');
CREATE INDEX velocity_reservations_op_idx
    ON velocity_reservations (operation_instance, state);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION risk_reservation_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'velocity_reservations: DELETE not permitted (release is a state transition)' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.scope_key IS DISTINCT FROM OLD.scope_key
       OR NEW.operation_instance IS DISTINCT FROM OLD.operation_instance
       OR NEW.amount_kobo IS DISTINCT FROM OLD.amount_kobo
       OR NEW.item_count IS DISTINCT FROM OLD.item_count THEN
        RAISE EXCEPTION 'velocity_reservations core fields are immutable' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER velocity_reservations_immutable
    BEFORE UPDATE OR DELETE ON velocity_reservations
    FOR EACH ROW EXECUTE FUNCTION risk_reservation_immutable();

CREATE TABLE recognized_devices (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_hash    text NOT NULL,
    label          text NOT NULL DEFAULT '',
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    last_session_id uuid,
    revoked_at     timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, device_hash)
);
CREATE INDEX recognized_devices_user_idx ON recognized_devices (user_id) WHERE revoked_at IS NULL;

CREATE TABLE risk_reviews (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id uuid NOT NULL REFERENCES risk_assessments (id) ON DELETE RESTRICT,
    reviewer_id   uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    decision      text NOT NULL CHECK (decision IN ('approved','rejected')),
    reason        text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (assessment_id, reviewer_id)
);
CREATE TRIGGER risk_reviews_immutable
    BEFORE UPDATE OR DELETE ON risk_reviews
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- Beneficiary versioning + destination integrity. Existing rows are
-- version 1 with first_seen semantics from created_at; destination
-- digest is backfilled lazily by the service (keyed HMAC requires the
-- application key and cannot be computed in SQL) — empty digest means
-- "not yet bound", never trusted as a stable destination identity.
ALTER TABLE beneficiaries
    ADD COLUMN first_seen_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN destination_version integer NOT NULL DEFAULT 1 CHECK (destination_version >= 1),
    ADD COLUMN destination_changed_at timestamptz,
    ADD COLUMN destination_digest text NOT NULL DEFAULT '';
UPDATE beneficiaries SET first_seen_at = created_at WHERE first_seen_at > created_at;

-- Deposit distribution risk hold (DepositDailyKobo, R-19): the credit
-- itself is a provider fact and is never refused; exceeding the rolling
-- deposit cap sets this flag and distribution holds (owner confirmation
-- via ConfirmSalary clears it after review).
ALTER TABLE salary_deposits
    ADD COLUMN risk_hold boolean NOT NULL DEFAULT false;

-- Phase 16 permissions + role mappings.
INSERT INTO permissions (name, description) VALUES
 ('risk:review', 'Decide independent risk reviews'),
 ('risk:policy:read', 'Read risk policies'),
 ('risk:policy:propose', 'Propose risk policy versions'),
 ('risk:policy:decide', 'Activate risk policies via approval')
ON CONFLICT (name) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON TRUE
WHERE (r.name = 'compliance' AND p.name IN ('risk:review','risk:policy:read'))
   OR (r.name = 'security_admin' AND p.name IN ('risk:review','risk:policy:read','risk:policy:propose','risk:policy:decide'))
   OR (r.name = 'finance_ops' AND p.name IN ('risk:policy:read'))
ON CONFLICT DO NOTHING;

INSERT INTO approval_policies (operation_type, maker_permission, checker_permission, quorum, ttl_minutes, step_up_required) VALUES
 ('risk.policy.activate', 'risk:policy:propose', 'risk:policy:decide', 1, 30, true)
ON CONFLICT (operation_type) DO NOTHING;

-- Least-privilege grants (guarded; fresh installs without roles migrate).
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'GRANT SELECT ON risk_policies TO paysplit_app';
        EXECUTE 'GRANT INSERT ON risk_policies, risk_policy_rules TO paysplit_app';
        EXECUTE 'GRANT UPDATE (active, effective_from, effective_to, approved_by, approval_intent_id) ON risk_policies TO paysplit_app';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON risk_assessments TO paysplit_app';
        EXECUTE 'GRANT SELECT, INSERT ON risk_assessment_events, risk_reviews TO paysplit_app';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON velocity_reservations, recognized_devices TO paysplit_app';
        EXECUTE 'REVOKE DELETE ON risk_policies, risk_policy_rules, risk_assessments, risk_assessment_events, velocity_reservations, risk_reviews FROM paysplit_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_worker') THEN
        EXECUTE 'GRANT SELECT ON risk_policies, risk_policy_rules TO paysplit_worker';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON risk_assessments, velocity_reservations TO paysplit_worker';
        EXECUTE 'GRANT SELECT, INSERT ON risk_assessment_events TO paysplit_worker';
        EXECUTE 'REVOKE ALL ON risk_policies, risk_assessment_events FROM paysplit_worker';
        EXECUTE 'GRANT SELECT ON risk_policies, risk_policy_rules, risk_assessment_events TO paysplit_worker';
        EXECUTE 'REVOKE ALL ON recognized_devices, risk_reviews FROM paysplit_worker';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_migrator') THEN
        EXECUTE 'GRANT ALL ON ALL TABLES IN SCHEMA public TO paysplit_migrator';
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Rollback: policy mode 'disabled'/observe is the safe operational
-- rollback (schema retained, reservations drain by expiry). Dropping
-- Phase 16 tables destroys decision evidence and MUST NOT be used to
-- resurrect consumed step-up evidence or bypass mandatory controls;
-- velocity reservations for ambiguous provider outcomes must drain via
-- reconciliation, never be released by rollback.
DROP TABLE IF EXISTS risk_reviews;
DROP TABLE IF EXISTS recognized_devices;
DROP TABLE IF EXISTS velocity_reservations;
DROP TABLE IF EXISTS risk_assessment_events;
DROP TABLE IF EXISTS risk_assessments;
DROP TABLE IF EXISTS risk_policy_rules;
DROP TABLE IF EXISTS risk_policies;
DELETE FROM approval_policies WHERE operation_type = 'risk.policy.activate';
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS risk_hold;
ALTER TABLE beneficiaries DROP COLUMN IF EXISTS first_seen_at;
ALTER TABLE beneficiaries DROP COLUMN IF EXISTS destination_version;
ALTER TABLE beneficiaries DROP COLUMN IF EXISTS destination_changed_at;
ALTER TABLE beneficiaries DROP COLUMN IF EXISTS destination_digest;
DROP FUNCTION IF EXISTS risk_reservation_immutable();
DROP FUNCTION IF EXISTS risk_assessment_immutable();
DROP FUNCTION IF EXISTS risk_policy_no_direct_activation();
