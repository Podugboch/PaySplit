-- PaySplit PostgreSQL least-privilege provisioning (Security 2.0, revised
-- in the Phase 12 acceptance review to an explicit per-table matrix).
--
-- Run ONCE per environment by a superuser/migration owner, NOT by the
-- application and NOT via goose. Example (isolated local database):
--
--   psql "$ADMIN_URL" \
--     -v app_password='...' -v worker_password='...' \
--     -v readonly_password='...' -v migrator_password='...' \
--     -f scripts/postgres_roles.sql
--
-- Passwords are psql variables, never stored in this file. On hosted
-- Postgres (Supabase/Render) create equivalent roles via the provider,
-- then apply the same matrix (schema ownership stays with the provider
-- postgres role there by design). Runtime roles hold NO membership in
-- paysplit_migrator and cannot assume it.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_migrator') THEN
        CREATE ROLE paysplit_migrator LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        CREATE ROLE paysplit_app LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_worker') THEN
        CREATE ROLE paysplit_worker LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_readonly') THEN
        CREATE ROLE paysplit_readonly LOGIN;
    END IF;
END $$;

ALTER ROLE paysplit_migrator WITH LOGIN PASSWORD :'migrator_password';
ALTER ROLE paysplit_app WITH LOGIN PASSWORD :'app_password';
ALTER ROLE paysplit_worker WITH LOGIN PASSWORD :'worker_password';
ALTER ROLE paysplit_readonly WITH LOGIN PASSWORD :'readonly_password';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO paysplit_migrator, paysplit_app, paysplit_worker, paysplit_readonly;
GRANT CREATE ON SCHEMA public TO paysplit_migrator;

-- ---------------------------------------------------------------------
-- API runtime role (paysplit_app): HTTP handlers + synchronous auth mail.
-- ---------------------------------------------------------------------
GRANT SELECT ON
    users, auth_sessions, auth_refresh_tokens, auth_one_time_tokens, auth_login_attempts,
    rate_limit_buckets, audit_logs, wallets, ledger_accounts, ledger_transactions, ledger_entries,
    beneficiaries, beneficiary_provider_mappings, split_rules, split_allocations, split_executions,
    payouts, payment_intents, payment_attempts, payment_intent_events, salary_deposits,
    payroll_sources, provenance_entries, deposit_classification_events, user_provenance_balances,
    jobs, job_events, webhook_events, notifications, kyc_verifications, virtual_accounts,
    salary_schedules, idempotency_keys, system_controls, circuit_breaker_state,
    reconciliation_cursors, reconciliation_runs, financial_discrepancies, discrepancy_events,
    operational_alerts, routing_decisions, provider_verification_evidence,
    provider_funding_snapshots, provider_funding_reservations, provider_routing_status
    TO paysplit_app;

GRANT INSERT ON
    users, auth_sessions, auth_refresh_tokens, auth_one_time_tokens, auth_login_attempts,
    rate_limit_buckets, audit_logs, wallets, ledger_accounts, ledger_transactions, ledger_entries,
    beneficiaries, beneficiary_provider_mappings, split_rules, split_allocations, split_executions,
    payouts, payment_intents, payment_attempts, payment_intent_events, salary_deposits,
    payroll_sources, provenance_entries, deposit_classification_events, user_provenance_balances,
    jobs, job_events, webhook_events, notifications, kyc_verifications, virtual_accounts,
    salary_schedules, idempotency_keys, system_controls, circuit_breaker_state,
    financial_discrepancies, discrepancy_events, operational_alerts,
    routing_decisions, provider_verification_evidence,
    provider_funding_snapshots, provider_funding_reservations, provider_routing_status
    TO paysplit_app;

-- UPDATE everywhere the API writes, except append-only ledgers/audit/events.
GRANT UPDATE ON
    users, auth_sessions, auth_refresh_tokens, auth_one_time_tokens, auth_login_attempts,
    rate_limit_buckets, wallets, ledger_accounts,
    beneficiaries, beneficiary_provider_mappings, split_rules, split_allocations, split_executions,
    payouts, payment_intents, payment_attempts, salary_deposits,
    payroll_sources, user_provenance_balances,
    jobs, webhook_events, notifications, kyc_verifications, virtual_accounts,
    salary_schedules, idempotency_keys, system_controls, circuit_breaker_state,
    financial_discrepancies, operational_alerts,
    provider_funding_reservations, provider_routing_status
    TO paysplit_app;

-- DELETE only where application code hard-deletes (verified by grep):
-- throttle/rate-limit/idempotency expiry and rule/schedule removal.
GRANT DELETE ON auth_login_attempts, rate_limit_buckets, idempotency_keys, split_rules, salary_schedules
    TO paysplit_app;

-- ---------------------------------------------------------------------
-- Worker runtime role (paysplit_worker): jobs, reconciliation, delivery.
-- No auth tables at all; users is column-restricted (KYC outcome only).
-- ---------------------------------------------------------------------
GRANT SELECT ON
    users, wallets, ledger_accounts, ledger_transactions, ledger_entries,
    beneficiaries, beneficiary_provider_mappings, split_rules, split_allocations, split_executions,
    payouts, payment_intents, payment_attempts, payment_intent_events, salary_deposits,
    payroll_sources, provenance_entries, deposit_classification_events, user_provenance_balances,
    jobs, job_events, webhook_events, notifications, kyc_verifications, virtual_accounts,
    salary_schedules, system_controls, circuit_breaker_state,
    reconciliation_cursors, reconciliation_runs, financial_discrepancies, discrepancy_events,
    operational_alerts, routing_decisions, provider_verification_evidence,
    provider_funding_snapshots, provider_funding_reservations, provider_routing_status,
    audit_logs
    TO paysplit_worker;

GRANT INSERT ON
    ledger_accounts, ledger_transactions, ledger_entries,
    split_executions, split_allocations, payouts, payment_intents, payment_attempts, payment_intent_events,
    salary_deposits, payroll_sources, provenance_entries, deposit_classification_events,
    user_provenance_balances, jobs, job_events, notifications,
    reconciliation_runs, financial_discrepancies, discrepancy_events, operational_alerts,
    routing_decisions, provider_funding_reservations, circuit_breaker_state
    TO paysplit_worker;

GRANT UPDATE ON
    wallets, ledger_accounts,
    split_executions, payouts, payment_intents, payment_attempts, salary_deposits,
    payroll_sources, user_provenance_balances,
    jobs, webhook_events, notifications, kyc_verifications,
    salary_schedules, circuit_breaker_state,
    reconciliation_cursors, reconciliation_runs, financial_discrepancies,
    operational_alerts, provider_routing_status, provider_funding_reservations
    TO paysplit_worker;

-- Column-level restriction: worker may record KYC outcomes on users,
-- nothing else (no password_hash, role, status, or token_version writes).
GRANT UPDATE (kyc_status, kyc_tier, updated_at) ON users TO paysplit_worker;

-- Phase 18 acceptance (F): worker settlement/failure paths update
-- allocation status only (split.UpdateAllocationStatus). Column-scoped
-- grant: no amount/destination mutation for the worker role.
GRANT UPDATE (status, error, updated_at) ON split_allocations TO paysplit_worker;

-- ---------------------------------------------------------------------
-- Reporting role: SELECT on safe views ONLY. No base-table access, so
-- password hashes, tokens, demographics, and payloads are unreachable.
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW reporting_users AS
    SELECT id, role, status, kyc_status, kyc_tier, token_version, created_at FROM users;
CREATE OR REPLACE VIEW reporting_ledger_accounts AS
    SELECT code, name, type, normal_side, balance FROM ledger_accounts;
CREATE OR REPLACE VIEW reporting_payouts_daily AS
    SELECT date_trunc('day', created_at) AS day, status,
           COUNT(*) AS payout_count, SUM(amount_kobo) AS amount_kobo
    FROM payouts GROUP BY 1, 2;
CREATE OR REPLACE VIEW reporting_webhook_summary AS
    SELECT provider, event_type, status, attempts, received_at, processed_at
    FROM webhook_events;
CREATE OR REPLACE VIEW reporting_kyc_summary AS
    SELECT provider, id_type, status, tier_awarded, COUNT(*) AS attempt_count
    FROM kyc_verifications GROUP BY 1, 2, 3, 4;
GRANT SELECT ON reporting_users, reporting_ledger_accounts, reporting_payouts_daily,
    reporting_webhook_summary, reporting_kyc_summary TO paysplit_readonly;

-- ---------------------------------------------------------------------
-- Migrator: full rights (migration execution only; never used at runtime).
-- ---------------------------------------------------------------------
GRANT ALL ON ALL TABLES IN SCHEMA public TO paysplit_migrator;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO paysplit_migrator;

-- Sequences: all PKs are uuid defaults; none exist today. Future sequences
-- created by the migrator are covered by default privileges below.

-- Functions: no SECURITY DEFINER functions exist in this schema. Revoke
-- blanket PUBLIC EXECUTE and grant only the trigger functions runtime
-- roles need for triggers to fire.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT EXECUTE ON FUNCTION forbid_mutation() TO paysplit_app, paysplit_worker;
GRANT EXECUTE ON FUNCTION bump_token_version_on_security_change() TO paysplit_app, paysplit_worker;
GRANT EXECUTE ON FUNCTION check_ledger_transaction_balanced() TO paysplit_app, paysplit_worker;
GRANT EXECUTE ON FUNCTION check_ledger_transaction_nonempty() TO paysplit_app, paysplit_worker;

-- Default privileges for FUTURE migrator-created tables: runtime DML
-- (no DELETE anywhere by default; grant it per-table only where code
-- hard-deletes). Views are NOT auto-granted to reporting (manual review).
ALTER DEFAULT PRIVILEGES FOR ROLE paysplit_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE ON TABLES TO paysplit_app;
ALTER DEFAULT PRIVILEGES FOR ROLE paysplit_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE ON TABLES TO paysplit_worker;
ALTER DEFAULT PRIVILEGES FOR ROLE paysplit_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO paysplit_app, paysplit_worker;
-- Sequences existing at script-apply time (default privileges only
-- cover future tables). Phase 18 acceptance F: worker intent-event
-- inserts failed without this under real restricted roles.
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO paysplit_app, paysplit_worker;

-- ---------------------------------------------------------------------
-- Phase 13 posting boundary (migration 00020): runtime roles may NOT
-- insert ledger rows directly; all postings go through the controlled
-- SECURITY DEFINER function. Applied at cutover (after 00020 runs):
--   REVOKE INSERT ON ledger_transactions, ledger_entries FROM ...;
--   (function EXECUTE is granted by migration 00020 to app/worker)
GRANT EXECUTE ON FUNCTION post_ledger_transaction(text, text, text, uuid, uuid[], text[], bigint[])
    TO paysplit_app, paysplit_worker;
GRANT EXECUTE ON FUNCTION rbac_assign_role(uuid, uuid, text, text, text, uuid, text, text)
    TO paysplit_app;
-- Uncomment at cutover:
-- REVOKE INSERT ON ledger_transactions, ledger_entries FROM paysplit_app, paysplit_worker;
-- ---------------------------------------------------------------------
GRANT SELECT ON user_roles, roles, permissions, role_permissions, audit_events, audit_chain_head
    TO paysplit_app, paysplit_worker;
GRANT INSERT, UPDATE, DELETE ON user_roles TO paysplit_app;
GRANT INSERT ON audit_events TO paysplit_app, paysplit_worker;
GRANT SELECT, UPDATE ON audit_chain_head TO paysplit_app, paysplit_worker;
-- Readonly reporting gains the audit summary view (no base-table access):
CREATE OR REPLACE VIEW reporting_audit_summary AS
    SELECT action, outcome, COUNT(*) AS event_count FROM audit_events GROUP BY 1, 2;
GRANT SELECT ON reporting_audit_summary TO paysplit_readonly;

-- Phase 15 (migration 00025): MFA tables. The API role gets the DML
-- the factor/pre-auth/step-up code paths need; the worker role gets
-- NOTHING (workers never touch factors, recovery codes, pre-auth
-- challenges or step-up evidence).
GRANT SELECT, INSERT, UPDATE ON user_mfa_factors, user_recovery_codes,
    stepup_challenges, preauth_challenges, mfa_attempts TO paysplit_app;
GRANT DELETE ON user_recovery_codes TO paysplit_app;
REVOKE ALL ON user_mfa_factors, user_recovery_codes,
    stepup_challenges, preauth_challenges, mfa_attempts, mfa_enrollment_grants FROM paysplit_worker;
-- Enrollment grants: issuance is migrator-only; the API role may only
-- validate/consume through the definer functions (no table DML).
REVOKE ALL ON mfa_enrollment_grants FROM paysplit_app, paysplit_worker;
REVOKE EXECUTE ON FUNCTION issue_mfa_enrollment_grant(uuid, text, text, integer) FROM PUBLIC, paysplit_app, paysplit_worker;
GRANT EXECUTE ON FUNCTION issue_mfa_enrollment_grant(uuid, text, text, integer) TO paysplit_migrator;
REVOKE EXECUTE ON FUNCTION mfa_enrollment_grant_valid(text, uuid), mfa_enrollment_grant_consume(text, uuid) FROM PUBLIC, paysplit_worker;
GRANT EXECUTE ON FUNCTION mfa_enrollment_grant_valid(text, uuid), mfa_enrollment_grant_consume(text, uuid) TO paysplit_app;
-- Step-up policy designation is migrator-controlled only.
REVOKE UPDATE (step_up_required) ON approval_policies FROM paysplit_app, paysplit_worker;

-- Phase 16 (migration 00026): financial risk tables. App role: policy
-- drafts + column-restricted activation columns only (no rule UPDATE,
-- no mode/threshold weakening, no DELETE on evidence tables); devices
-- full DML (hashes only). Worker: assessment/reservation paths for
-- scheduled/submission choke points, NO policy writes, NO devices,
-- NO reviews.
GRANT SELECT ON risk_policies, risk_policy_rules TO paysplit_app, paysplit_worker;
GRANT INSERT ON risk_policies, risk_policy_rules TO paysplit_app;
-- Phase 16 hardening (00027): activation via definer function only.
REVOKE UPDATE (active, effective_from, effective_to, approved_by, approval_intent_id) ON risk_policies FROM paysplit_app;
GRANT SELECT, INSERT, UPDATE ON risk_assessments TO paysplit_app, paysplit_worker;
GRANT SELECT, INSERT ON risk_assessment_events TO paysplit_app, paysplit_worker;
GRANT SELECT, INSERT, UPDATE ON velocity_reservations TO paysplit_app, paysplit_worker;
GRANT SELECT, INSERT, UPDATE ON recognized_devices TO paysplit_app;
GRANT SELECT ON risk_reviews TO paysplit_app;
REVOKE INSERT ON risk_reviews FROM paysplit_app;
REVOKE EXECUTE ON FUNCTION record_risk_review(uuid, uuid, uuid, text, text), activate_risk_policy(uuid, uuid, uuid) FROM PUBLIC, paysplit_app, paysplit_worker;
GRANT EXECUTE ON FUNCTION record_risk_review(uuid, uuid, uuid, text, text), activate_risk_policy(uuid, uuid, uuid) TO paysplit_app;
REVOKE DELETE ON risk_policies, risk_policy_rules, risk_assessments,
    risk_assessment_events, velocity_reservations, risk_reviews
    FROM paysplit_app, paysplit_worker;
REVOKE ALL ON recognized_devices, risk_reviews FROM paysplit_worker;
REVOKE UPDATE, INSERT, DELETE ON risk_policies, risk_policy_rules FROM paysplit_worker;

-- Phase 20 (migration 00031): recovery quarantine state. Runtime roles may
-- READ the gate state only; set/clear are migrator-only SECURITY DEFINER
-- functions reachable solely with migrator credentials (operator CLIs).
GRANT SELECT ON recovery_state, recovery_clearances TO paysplit_app, paysplit_worker;
REVOKE INSERT, UPDATE, DELETE ON recovery_state, recovery_clearances FROM paysplit_app, paysplit_worker;
REVOKE EXECUTE ON FUNCTION recovery_set_quarantine(text), recovery_clear(bigint, text, uuid, uuid)
    FROM PUBLIC, paysplit_app, paysplit_worker;
GRANT EXECUTE ON FUNCTION recovery_set_quarantine(text), recovery_clear(bigint, text, uuid, uuid)
    TO paysplit_migrator;
