-- +goose Up
-- Security 2.0 Phase 13: granular RBAC + protected audit chain.
--
-- Authorization model: roles own permissions; user_roles assignments are
-- the ONLY grant path (reasons mandatory, expiry supported, revocation
-- by row deletion). The legacy users.role column is retained during the
-- transition and mapped by the application (admin -> security_admin +
-- finance_ops is NOT automatic; see PHASE_13 report) — authorization
-- decisions after this migration read assignments, falling back to the
-- legacy mapping ONLY when RBAC tables are empty for a user AND the
-- dual-gate compatibility window is explicitly enabled by config.
-- Default-deny: no assignment + no legacy fallback = no permission.

CREATE TABLE roles (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE permissions (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE role_permissions (
    role_id       uuid NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_id uuid NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_roles (
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id    uuid NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    granted_by uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    reason     text NOT NULL CHECK (char_length(reason) >= 3),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id),
    -- No self-grant at the DB layer (application enforces the same rule;
    -- this CHECK is defence in depth for direct-SQL attempts).
    CHECK (user_id <> granted_by)
);
CREATE INDEX user_roles_user_idx ON user_roles (user_id);
CREATE INDEX user_roles_live_idx ON user_roles (user_id)
    WHERE expires_at IS NULL;

-- Seed roles
INSERT INTO roles (name, description) VALUES
 ('customer', 'Account holder: own-resource operations'),
 ('support', 'Read-only customer context, masked views'),
 ('compliance', 'KYC oversight and discrepancy acknowledgement'),
 ('finance_ops', 'Reconciliation, queues, replay, discrepancy resolution'),
 ('security_admin', 'Role assignment and security configuration'),
 ('emergency_admin', 'Break-glass elevation (disabled until controls complete)'),
 ('auditor', 'Read-only audit and evidence access');

-- Seed permissions (resource:action)
INSERT INTO permissions (name, description) VALUES
 ('account:read:self', 'Read own profile'),
 ('account:write:self', 'Update own profile'),
 ('wallet:read:self', 'Read own wallets'),
 ('beneficiary:write:self', 'Manage own beneficiaries'),
 ('kyc:submit:self', 'Submit own KYC'),
 ('kyc:review', 'Review KYC evidence (compliance)'),
 ('split:execute:self', 'Execute own splits'),
 ('payout:execute:self', 'Retry own payouts'),
 ('salary:confirm:self', 'Confirm own salary classification'),
 ('ops:read', 'Operational health/status reads'),
 ('ledger:reconcile:read', 'Ledger reconciliation reads'),
 ('jobs:read', 'Job queue reads'),
 ('jobs:requeue', 'Requeue dead jobs'),
 ('webhooks:read', 'Webhook event reads'),
 ('webhooks:replay', 'Replay webhook events'),
 ('discrepancies:read', 'Read financial discrepancies'),
 ('discrepancies:resolve', 'Resolve financial discrepancies'),
 ('providers:read', 'Payment provider status reads'),
 ('routing:read', 'Routing evidence reads'),
 ('routing:verify', 'Record provider verification evidence'),
 ('routing:funding:record', 'Record provider funding snapshots'),
 ('routing:control', 'Enable/disable providers'),
 ('salary:read', 'Salary identification status reads'),
 ('salary:suspend', 'Suspend automatic distribution (stop-action)'),
 ('salary:resume', 'Resume automatic distribution (start-action)'),
 ('alerts:read', 'Operational alert reads'),
 ('alerts:resolve', 'Resolve operational alerts'),
 ('roles:assign', 'Assign/revoke roles'),
 ('audit:read', 'Read audit events'),
 ('audit:verify', 'Verify audit chain integrity'),
 ('salary:resume:propose', 'Propose salary resume'),
 ('salary:resume:decide', 'Decide salary resume'),
 ('routing:verify:propose', 'Propose routing verification recording'),
 ('routing:verify:decide', 'Decide routing verification recording'),
 ('routing:control:propose', 'Propose provider enable'),
 ('routing:control:decide', 'Decide provider enable'),
 ('routing:funding:propose', 'Propose funding snapshot recording'),
 ('routing:funding:decide', 'Decide funding snapshot recording'),
 ('discrepancies:resolve:propose', 'Propose discrepancy resolution'),
 ('discrepancies:resolve:decide', 'Decide discrepancy resolution'),
 ('jobs:requeue:propose', 'Propose dead-job requeue'),
 ('jobs:requeue:decide', 'Decide dead-job requeue'),
 ('webhooks:replay:propose', 'Propose webhook replay'),
 ('webhooks:replay:decide', 'Decide webhook replay'),
 ('roles:assign:propose', 'Propose privileged role assignment'),
 ('roles:assign:decide', 'Decide privileged role assignment'),
 ('payout:retry:propose', 'Propose high-risk payout retry'),
 ('payout:retry:decide', 'Decide high-risk payout retry'),
 ('emergency:elevate', 'Break-glass elevation (disabled by default)');

-- Role -> permission mappings
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON TRUE
WHERE ((r.name = 'customer' AND p.name IN (
    'account:read:self','account:write:self','wallet:read:self','beneficiary:write:self',
    'kyc:submit:self','split:execute:self','payout:execute:self','payout:retry:propose','salary:confirm:self'))
   OR (r.name = 'support' AND p.name IN (
    'ops:read','audit:read'))
   OR (r.name = 'compliance' AND p.name IN (
    'kyc:review','discrepancies:read','ledger:reconcile:read','salary:read','audit:read','ops:read'))
   OR (r.name = 'finance_ops' AND p.name IN (
    'ops:read','ledger:reconcile:read','jobs:read','jobs:requeue','webhooks:read','webhooks:replay',
    'discrepancies:read','discrepancies:resolve','providers:read','routing:read',
    'routing:funding:record','routing:funding:propose','routing:funding:decide','jobs:requeue:propose','jobs:requeue:decide','webhooks:replay:propose','webhooks:replay:decide','discrepancies:resolve:propose','discrepancies:resolve:decide','payout:retry:decide','salary:read','alerts:read','alerts:resolve','audit:read'))
   OR (r.name = 'security_admin' AND p.name IN (
    'ops:read','providers:read','routing:read','routing:verify','routing:control',
    'salary:suspend','salary:resume','salary:resume:propose','salary:resume:decide','routing:control:propose','routing:control:decide','routing:verify:propose','routing:verify:decide','roles:assign:propose','roles:assign:decide','alerts:read','roles:assign','audit:read','audit:verify'))
   OR (r.name = 'auditor' AND p.name IN (
    'ops:read','ledger:reconcile:read','jobs:read','webhooks:read','discrepancies:read',
    'providers:read','routing:read','salary:read','alerts:read','kyc:review','audit:read','audit:verify'))
   OR (r.name = 'emergency_admin' AND p.name IN (
    'ops:read','salary:suspend','audit:read')));

-- Protected audit chain.
CREATE TABLE audit_events (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    seq           bigint NOT NULL,
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    actor_id      uuid,
    actor_type    text NOT NULL DEFAULT 'system',
    session_id    uuid,
    permission    text NOT NULL DEFAULT '',
    action        text NOT NULL,
    target_type   text NOT NULL DEFAULT '',
    target_id     text NOT NULL DEFAULT '',
    outcome       text NOT NULL CHECK (outcome IN ('success','failure','denied')),
    reason_code   text NOT NULL DEFAULT '',
    request_id    text NOT NULL DEFAULT '',
    ip            inet,
    metadata      jsonb NOT NULL DEFAULT '{}'::jsonb,
    format_version integer NOT NULL DEFAULT 1,
    prev_hash     text NOT NULL,
    entry_hash    text NOT NULL,
    UNIQUE (seq)
);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_id, occurred_at);
CREATE INDEX audit_events_action_idx ON audit_events (action, occurred_at);

CREATE TABLE audit_chain_head (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    last_seq    bigint NOT NULL DEFAULT 0,
    last_hash   text NOT NULL DEFAULT 'GENESIS',
    updated_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO audit_chain_head (id, last_seq, last_hash) VALUES (true, 0, 'GENESIS');

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    RAISE EXCEPTION 'table % is append-only: % is not permitted', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_events_immutable
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION forbid_audit_mutation();

-- +goose Down
DROP TRIGGER IF EXISTS audit_events_immutable ON audit_events;
DROP FUNCTION IF EXISTS forbid_audit_mutation();
DROP TABLE IF EXISTS audit_chain_head;
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS permissions;
DROP TABLE IF EXISTS roles;
