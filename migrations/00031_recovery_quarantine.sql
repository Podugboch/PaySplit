-- +goose Up
-- Security 2.0 Phase 20: disaster-recovery quarantine and authorization epochs.
--
-- 1. recovery_state (singleton): the durable recovery boundary. A database
--    upgraded to this migration starts QUARANTINED (fail-closed genesis):
--    a restored snapshot must never become eligible for ordinary financial
--    execution merely because the app can connect. Quarantine is cleared
--    only by recovery_clear (below), never by runtime DML (runtime roles
--    hold SELECT only; no UPDATE/INSERT/DELETE grants exist for them).
-- 2. recovery_set_quarantine(p_backup_digest): migrator/definer-only. Used
--    by restore tooling BEFORE the restored database serves traffic: bumps
--    the recovery epoch, sets quarantined=true, records the backup digest,
--    and makes restored execution authority unusable: pending approval
--    intents expire, unused recovery codes are consumed, completed step-up
--    evidence is consumed, outstanding MFA enrollment grants are consumed.
--    Historical rows are preserved; only reusability is removed.
-- 3. recovery_clear(p_epoch, p_evidence_digest, p_maker, p_checker):
--    migrator/definer-only. Requires a matching epoch, a non-empty evidence
--    digest (reconciliation/verification report reference), and distinct
--    maker/checker identities. Appends an immutable recovery_clearances row
--    and flips quarantined=false. Stale/replayed clearances are rejected by
--    the epoch + state checks and the append-only clearance log.
-- 4. auth_sessions.recovery_epoch: sessions are bound to the epoch in which
--    they were created. The session validator rejects sessions whose epoch
--    differs from the current recovery epoch, so a restored snapshot cannot
--    resurrect revoked sessions or refresh families (they fail closed and
--    the user re-authenticates, including fresh MFA where policy requires).
--    This is NOT an absolute session lifetime (R-50 remains open by design);
--    it is a recovery-time invalidation boundary only.
--
-- Rollback: the Down migration exists for development only. Rolling back
-- across 00031 in production would resurrect pre-quarantine authority and is
-- prohibited; recovery from a bad 00031 state is forward-fix or restore.

-- +goose StatementBegin
CREATE TABLE recovery_state (
    id             boolean PRIMARY KEY DEFAULT true CHECK (id),
    epoch          bigint NOT NULL DEFAULT 0,
    quarantined    boolean NOT NULL DEFAULT true,
    backup_digest  text NOT NULL DEFAULT '',
    updated_at     timestamptz NOT NULL DEFAULT now()
);
-- +goose StatementEnd

INSERT INTO recovery_state (id, epoch, quarantined, backup_digest)
VALUES (true, 0, true, '')
ON CONFLICT (id) DO NOTHING;

-- +goose StatementBegin
CREATE TABLE recovery_clearances (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch           bigint NOT NULL,
    backup_digest   text NOT NULL DEFAULT '',
    evidence_digest text NOT NULL,
    maker_id        uuid NOT NULL,
    checker_id      uuid NOT NULL CHECK (maker_id <> checker_id),
    created_at      timestamptz NOT NULL DEFAULT now()
);
-- +goose StatementEnd

CREATE INDEX recovery_clearances_epoch_idx ON recovery_clearances (epoch, created_at);

-- Append-only clearances (same trigger family as other evidence tables).
-- +goose StatementBegin
CREATE TRIGGER recovery_clearances_immutable
    BEFORE UPDATE OR DELETE ON recovery_clearances
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
-- +goose StatementEnd

ALTER TABLE auth_sessions
    ADD COLUMN recovery_epoch bigint NOT NULL DEFAULT 0;

-- Runtime roles may READ recovery state (gate checks) but never write it.
-- Guarded grants (fresh installs without provisioned roles migrate cleanly).
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'GRANT SELECT ON recovery_state, recovery_clearances TO paysplit_app';
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON recovery_state, recovery_clearances FROM paysplit_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_worker') THEN
        EXECUTE 'GRANT SELECT ON recovery_state, recovery_clearances TO paysplit_worker';
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON recovery_state, recovery_clearances FROM paysplit_worker';
    END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION recovery_set_quarantine(p_backup_digest text)
    RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_epoch bigint;
BEGIN
    -- Final acceptance §D linearization: exclusive advisory boundary lock
    -- (financial transactions hold it shared via RequireFinancialAllowedTx;
    -- advisory locks avoid requiring UPDATE privilege on recovery_state
    -- from restricted runtime roles).
    PERFORM pg_advisory_xact_lock(hashtextextended('paysplit-recovery-boundary', 0));
    IF p_backup_digest IS NULL OR p_backup_digest = '' THEN
        RAISE EXCEPTION 'recovery_set_quarantine: backup digest required';
    END IF;
    UPDATE recovery_state
       SET epoch = epoch + 1, quarantined = true, backup_digest = p_backup_digest,
           updated_at = now()
     WHERE id = true
     RETURNING epoch INTO v_epoch;
    IF v_epoch IS NULL THEN
        RAISE EXCEPTION 'recovery_set_quarantine: recovery_state missing';
    END IF;
    -- Restored execution authority becomes unusable (history preserved).
    UPDATE approval_intents SET state = 'EXPIRED', updated_at = now()
     WHERE state = 'PENDING';
    UPDATE user_recovery_codes SET used_at = now() WHERE used_at IS NULL;
    UPDATE stepup_challenges SET evidence_consumed_at = now()
     WHERE evidence_consumed_at IS NULL AND completed_at IS NOT NULL;
    UPDATE mfa_enrollment_grants SET consumed_at = now()
     WHERE consumed_at IS NULL;
    -- Final acceptance §C: credentials and privileges that may have been
    -- revoked/consumed/superseded AFTER the backup cannot be trusted from
    -- the snapshot. Conservatively reauthorize from scratch:
    --  * passwords: sentinel value that can never verify (users must use
    --    the existing forgot-password reset flow);
    --  * token_version bump for every user (all pre-restore JWTs die even
    --    apart from the session-epoch binding);
    --  * legacy binary 'admin' role demoted to 'user' (privileged access
    --    is re-granted via maker-checker assignment post-recovery);
    --  * all granular role assignments removed (re-grant post-recovery);
    --  * all MFA factors revoked (re-enrollment via post-recovery grants);
    --  * all risk policies deactivated (a policy must be re-activated
    --    through the existing maker-checker activation path).
    UPDATE users
       SET password_hash = 'RECOVERY-RESET-REQUIRED',
           token_version = token_version + 1,
           role = CASE WHEN role = 'admin' THEN 'user' ELSE role END,
           updated_at = now()
     WHERE password_hash <> 'RECOVERY-RESET-REQUIRED';
    DELETE FROM user_roles;
    UPDATE user_mfa_factors SET status = 'revoked', revoked_at = now()
     WHERE status IN ('pending', 'active', 'suspended');
    UPDATE risk_policies SET active = false WHERE active;
    -- Final acceptance §C: restored worker/scheduler authority dies too.
    -- Every running job returns to queued with its claim cleared and its
    -- fencing token bumped, so a pre-backup worker holding the old token
    -- can neither complete nor fence against the restored row (Phase 18
    -- fencing re-validation fails closed; the job is re-claimed fresh
    -- after clearance). Attempts/last_error history is preserved.
    UPDATE jobs
       SET status = 'queued', locked_at = NULL, locked_by = NULL,
           lease_expires_at = NULL, fencing_token = fencing_token + 1,
           updated_at = now()
     WHERE status = 'running';
    RETURN v_epoch;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION recovery_clear(
    p_epoch bigint,
    p_evidence_digest text,
    p_maker uuid,
    p_checker uuid
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_epoch bigint;
    v_quarantined boolean;
    v_backup_digest text;
BEGIN
    -- §D linearization boundary (see recovery_set_quarantine).
    PERFORM pg_advisory_xact_lock(hashtextextended('paysplit-recovery-boundary', 0));
    IF p_maker IS NULL OR p_checker IS NULL OR p_maker = p_checker THEN
        RAISE EXCEPTION 'recovery_clear: distinct maker and checker required';
    END IF;
    IF p_evidence_digest IS NULL OR p_evidence_digest = '' THEN
        RAISE EXCEPTION 'recovery_clear: evidence digest required';
    END IF;
    SELECT epoch, quarantined, backup_digest INTO v_epoch, v_quarantined, v_backup_digest
      FROM recovery_state WHERE id = true FOR UPDATE;
    IF v_epoch IS NULL THEN
        RAISE EXCEPTION 'recovery_clear: recovery_state missing';
    END IF;
    IF NOT v_quarantined THEN
        RAISE EXCEPTION 'recovery_clear: database is not quarantined (stale or replayed clearance)';
    END IF;
    IF p_epoch <> v_epoch THEN
        RAISE EXCEPTION 'recovery_clear: epoch mismatch (stale clearance)';
    END IF;
    INSERT INTO recovery_clearances (epoch, backup_digest, evidence_digest, maker_id, checker_id)
    VALUES (v_epoch, v_backup_digest, p_evidence_digest, p_maker, p_checker);
    UPDATE recovery_state SET quarantined = false, updated_at = now() WHERE id = true;
END;
$$;
-- +goose StatementEnd

-- Definer-only execution: revoke the default PUBLIC EXECUTE grant.
REVOKE EXECUTE ON FUNCTION recovery_set_quarantine(text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION recovery_clear(bigint, text, uuid, uuid) FROM PUBLIC;

-- +goose Down
-- Final acceptance §J: downgrade across 00031 is refused once the recovery
-- boundary has ever been exercised (any clearance recorded, or epoch
-- advanced by a quarantine-set). Removing recovery authority checks from a
-- database that has relied on them would resurrect pre-quarantine
-- authority. A never-exercised dev database (epoch 0, no clearances) may
-- still downgrade for local development.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM recovery_clearances)
       OR EXISTS (SELECT 1 FROM recovery_state WHERE epoch > 0) THEN
        RAISE EXCEPTION 'refusing downgrade across 00031: recovery quarantine has been exercised (clearances/epoch present); forward-fix or restore instead';
    END IF;
END $$;
-- +goose StatementEnd
DROP FUNCTION IF EXISTS recovery_clear(bigint, text, uuid, uuid);
DROP FUNCTION IF EXISTS recovery_set_quarantine(text);
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS recovery_epoch;
DROP TRIGGER IF EXISTS recovery_clearances_immutable ON recovery_clearances;
DROP TABLE IF EXISTS recovery_clearances;
DROP TABLE IF EXISTS recovery_state;
