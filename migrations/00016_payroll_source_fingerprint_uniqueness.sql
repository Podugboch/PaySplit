-- +goose Up
-- Stage A / B17: cross-version payroll-source uniqueness.
--
-- Sender fingerprints are HMACs, so the same sender account yields a
-- different stored fingerprint under each key version (and a fourth form,
-- the legacy bare hex). Uniqueness of ACTIVE payroll sources per
-- (user, provider, sender account) therefore cannot be a plain unique
-- index on the versioned fingerprint column alone.
--
-- This migration stores, next to the primary fingerprint, the full set of
-- equivalent forms of the same sender identity known at mint time
-- (versioned + bare for the current key and every retained previous key).
-- Creation/reactivation then runs a transactional overlap check over
-- these sets under a per-user row lock (see
-- salaryid.Service.CreatePayrollSource), with the pre-existing partial
-- unique index on (user_id, provider, sender_fingerprint) kept as a
-- same-version backstop.
--
-- Backfill is deliberately conservative: existing rows gain the singleton
-- set {their stored fingerprint}. No rows are deleted, merged, or
-- reassigned; deposits keep their payroll_source_id references and all
-- provenance history is untouched. Rows minted after this migration carry
-- the full form set, so rotation-time duplicates are detected
-- transactionally. (Pre-migration duplicates minted under different key
-- versions remain detectable only where their form sets overlap; see
-- docs/PREPUBLICATION_AUDIT_REPORT.md for the remediation procedure.)

ALTER TABLE payroll_sources
    ADD COLUMN sender_fingerprints text[] NOT NULL DEFAULT '{}';

UPDATE payroll_sources
    SET sender_fingerprints = ARRAY[sender_fingerprint]
    WHERE cardinality(sender_fingerprints) = 0;

CREATE INDEX payroll_sources_sender_fingerprints_gin
    ON payroll_sources USING GIN (sender_fingerprints) WHERE is_active;

-- Deposits snapshot the same form set at evidence time (the only moment
-- the raw sender account number is available), so owner confirmation that
-- creates a payroll source can run the same overlap check.
ALTER TABLE salary_deposits
    ADD COLUMN sender_fingerprints text[] NOT NULL DEFAULT '{}';

UPDATE salary_deposits
    SET sender_fingerprints = ARRAY[sender_fingerprint]
    WHERE sender_fingerprint IS NOT NULL AND cardinality(sender_fingerprints) = 0;

CREATE INDEX salary_deposits_sender_fingerprints_gin
    ON salary_deposits USING GIN (sender_fingerprints);

-- +goose Down
DROP INDEX IF EXISTS salary_deposits_sender_fingerprints_gin;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS sender_fingerprints;
DROP INDEX IF EXISTS payroll_sources_sender_fingerprints_gin;
ALTER TABLE payroll_sources DROP COLUMN IF EXISTS sender_fingerprints;
