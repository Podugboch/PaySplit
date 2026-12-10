-- +goose Up
-- Security 2.0 Phase 12: database-enforced data protection.
--
-- 1. Token-version trigger (closes R-21): ANY update that changes a
--    user's status or role — application path or direct SQL — bumps
--    token_version by exactly one. The BEFORE trigger computes the new
--    value from OLD, so repository paths that also increment can never
--    double-bump: the trigger value wins. Runtime roles cannot bypass
--    this (trigger management is owner-only once roles are separated;
--    see scripts/postgres_roles.sql).
-- 2. Provenance immutability triggers (00013 tables were described
--    append-only but never triggered).
-- 3. Deferred ledger balance constraint: at transaction commit, every
--    touched ledger transaction must have debits == credits. Legitimate
--    multi-entry postings within one DB transaction are unaffected;
--    partial/unbalanced postings fail the whole transaction.
-- 4. Protected-storage columns: encrypted webhook payloads alongside
--    redacted projections, and encrypted KYC demographics alongside the
--    legacy plaintext columns (plaintext is blanked by backfill; columns
--    are dropped only in a later, separately-approved migration).

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION bump_token_version_on_security_change() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    -- Monotonicity clamp: token_version can never decrease, even via
    -- direct SQL that tries to roll it back.
    IF NEW.token_version < OLD.token_version THEN
        NEW.token_version := OLD.token_version;
    END IF;
    IF OLD.status IS DISTINCT FROM NEW.status OR OLD.role IS DISTINCT FROM NEW.role THEN
        NEW.token_version := OLD.token_version + 1;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER users_token_version_on_security_change
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION bump_token_version_on_security_change();

CREATE TRIGGER provenance_entries_immutable
    BEFORE UPDATE OR DELETE ON provenance_entries
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

CREATE TRIGGER deposit_classification_events_immutable
    BEFORE UPDATE OR DELETE ON deposit_classification_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION check_ledger_transaction_balanced() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
DECLARE
    debits bigint;
    credits bigint;
    acct_side text;
    expected_after bigint;
BEGIN
    -- Balance-chain consistency for the inserted entry: balance_after
    -- must equal balance_before plus the signed delta for the account's
    -- normal side. (Continuity vs the previous entry is enforced by the
    -- application under account row locks; this rejects forged chains.)
    SELECT normal_side INTO acct_side FROM ledger_accounts WHERE id = NEW.account_id;
    IF acct_side = 'debit' THEN
        expected_after := NEW.balance_before + CASE WHEN NEW.direction = 'debit' THEN NEW.amount_kobo ELSE -NEW.amount_kobo END;
    ELSE
        expected_after := NEW.balance_before + CASE WHEN NEW.direction = 'credit' THEN NEW.amount_kobo ELSE -NEW.amount_kobo END;
    END IF;
    IF NEW.balance_after < 0 THEN
        RAISE EXCEPTION 'ledger entry would drive account negative: after=%', NEW.balance_after
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.balance_after <> expected_after THEN
        RAISE EXCEPTION 'ledger entry balance chain broken: before=% after=% expected=%',
            NEW.balance_before, NEW.balance_after, expected_after
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT
        COALESCE(SUM(amount_kobo) FILTER (WHERE direction = 'debit'), 0),
        COALESCE(SUM(amount_kobo) FILTER (WHERE direction = 'credit'), 0)
    INTO debits, credits
    FROM ledger_entries
    WHERE transaction_id = NEW.transaction_id;

    IF debits <> credits THEN
        RAISE EXCEPTION 'ledger transaction % is unbalanced: debits=% credits=%', NEW.transaction_id, debits, credits
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER ledger_entries_balanced
    AFTER INSERT ON ledger_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_ledger_transaction_balanced();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION check_ledger_transaction_nonempty() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM ledger_entries WHERE transaction_id = NEW.id) THEN
        RAISE EXCEPTION 'ledger transaction % has no entries (empty finalized transaction)', NEW.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER ledger_transactions_nonempty
    AFTER INSERT ON ledger_transactions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_ledger_transaction_nonempty();

ALTER TABLE webhook_events
    ADD COLUMN payload_encrypted text,
    ADD COLUMN payload_purged_at timestamptz;
CREATE INDEX webhook_events_payload_retention_idx
    ON webhook_events (processed_at) WHERE payload_encrypted IS NOT NULL;

ALTER TABLE kyc_verifications
    ADD COLUMN verified_first_name_cipher text,
    ADD COLUMN verified_last_name_cipher text,
    ADD COLUMN verified_dob_cipher text;

-- +goose Down
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS verified_dob_cipher;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS verified_last_name_cipher;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS verified_first_name_cipher;
DROP INDEX IF EXISTS webhook_events_payload_retention_idx;
ALTER TABLE webhook_events DROP COLUMN IF EXISTS payload_purged_at;
ALTER TABLE webhook_events DROP COLUMN IF EXISTS payload_encrypted;
DROP TRIGGER IF EXISTS ledger_transactions_nonempty ON ledger_transactions;
DROP FUNCTION IF EXISTS check_ledger_transaction_nonempty();
DROP TRIGGER IF EXISTS ledger_entries_balanced ON ledger_entries;
DROP FUNCTION IF EXISTS check_ledger_transaction_balanced();
DROP TRIGGER IF EXISTS deposit_classification_events_immutable ON deposit_classification_events;
DROP TRIGGER IF EXISTS provenance_entries_immutable ON provenance_entries;
DROP TRIGGER IF EXISTS users_token_version_on_security_change ON users;
DROP FUNCTION IF EXISTS bump_token_version_on_security_change();
