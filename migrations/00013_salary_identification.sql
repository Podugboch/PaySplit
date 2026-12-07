-- +goose Up
-- Phase 10C.1: additive salary-identification & provenance foundation.
-- Design: docs/SALARY_IDENTIFICATION_DESIGN.md (Phase 10B, refined).
-- This migration ONLY adds schema objects and a conservative backfill:
-- existing deposits become 'awaiting_confirmation' with zero identified
-- amounts, and existing collection balances backfill entirely to the
-- UNCONFIRMED provenance bucket. Nothing existing is reclassified as
-- salary, nothing is redistributed, and no live distribution path is
-- wired to these structures in 10C.1.

-- Trusted payroll sources (owner-confirmed employer patterns).
CREATE TABLE payroll_sources (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider           text NOT NULL CHECK (provider IN ('paystack', 'monnify')),
    sender_fingerprint text NOT NULL,          -- HMAC hex, never a raw account number
    sender_bank        text NOT NULL DEFAULT '',
    display_name       text NOT NULL DEFAULT '',
    narration_pattern  text NOT NULL DEFAULT '', -- case-insensitive substring, '' = any
    amount_min_kobo    bigint CHECK (amount_min_kobo IS NULL OR amount_min_kobo >= 0),
    amount_max_kobo    bigint CHECK (amount_max_kobo IS NULL OR amount_max_kobo >= 0),
    is_active          boolean NOT NULL DEFAULT true,
    confirmed_at       timestamptz NOT NULL DEFAULT now(),
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CHECK (amount_min_kobo IS NULL OR amount_max_kobo IS NULL OR amount_min_kobo <= amount_max_kobo)
);
CREATE INDEX payroll_sources_user_provider_idx
    ON payroll_sources (user_id, provider, sender_fingerprint) WHERE is_active;

-- Deposit-level classification + immutable evidence snapshot.
ALTER TABLE salary_deposits
    ADD COLUMN classification_status text NOT NULL DEFAULT 'awaiting_confirmation'
        CHECK (classification_status IN ('pending_evidence', 'awaiting_confirmation',
            'salary_eligible', 'non_salary_confirmed', 'held_reversed')),
    ADD COLUMN sender_name text,
    ADD COLUMN sender_bank text,
    ADD COLUMN sender_account_last4 text,
    ADD COLUMN sender_fingerprint text,
    ADD COLUMN narration text,
    ADD COLUMN identified_kobo bigint NOT NULL DEFAULT 0 CHECK (identified_kobo >= 0),
    ADD COLUMN consumed_kobo bigint NOT NULL DEFAULT 0 CHECK (consumed_kobo >= 0),
    ADD COLUMN classification_reason text,
    ADD COLUMN classified_at timestamptz,
    ADD COLUMN payroll_source_id uuid REFERENCES payroll_sources (id) ON DELETE SET NULL;
CREATE INDEX salary_deposits_user_classification_idx
    ON salary_deposits (user_id, classification_status, created_at DESC);

-- Per-user provenance counters (locked cache of provenance entry sums).
CREATE TABLE user_provenance_balances (
    user_id                     uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    identified_unconsumed_kobo  bigint NOT NULL DEFAULT 0 CHECK (identified_unconsumed_kobo >= 0),
    unconfirmed_unconsumed_kobo bigint NOT NULL DEFAULT 0 CHECK (unconfirmed_unconsumed_kobo >= 0),
    deficit_kobo                bigint NOT NULL DEFAULT 0 CHECK (deficit_kobo >= 0),
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

-- Append-only provenance ledger: allocation, reservation/consumption,
-- restoration and reversal movements at deposit granularity.
-- amount_kobo is the SIGNED delta of the named bucket.
CREATE TABLE provenance_entries (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    salary_deposit_id uuid REFERENCES salary_deposits (id) ON DELETE RESTRICT,
    payroll_source_id uuid REFERENCES payroll_sources (id) ON DELETE SET NULL,
    split_execution_id uuid REFERENCES split_executions (id) ON DELETE RESTRICT,
    kind              text NOT NULL CHECK (kind IN (
        'credit_unconfirmed', 'reclassify_to_identified', 'reclassify_from_unconfirmed',
        'consume_identified', 'consume_unconfirmed', 'restore_identified',
        'restore_unconfirmed', 'reversal_debit', 'deficit_covered')),
    bucket            text NOT NULL CHECK (bucket IN ('identified', 'unconfirmed', 'deficit')),
    amount_kobo       bigint NOT NULL,
    reference         text NOT NULL UNIQUE,
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX provenance_entries_user_idx ON provenance_entries (user_id, created_at);
CREATE INDEX provenance_entries_deposit_idx ON provenance_entries (salary_deposit_id, created_at);

-- Classification audit trail.
CREATE TABLE deposit_classification_events (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    salary_deposit_id uuid NOT NULL REFERENCES salary_deposits (id) ON DELETE RESTRICT,
    from_status       text,
    to_status         text NOT NULL,
    actor             text NOT NULL DEFAULT '',
    payroll_source_id uuid REFERENCES payroll_sources (id) ON DELETE SET NULL,
    reason            text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX deposit_classification_events_deposit_idx
    ON deposit_classification_events (salary_deposit_id, created_at);

-- Scheduler provenance preferences (additive; default = skip-and-notify).
ALTER TABLE salary_schedules
    ADD COLUMN allow_partial_distribution boolean NOT NULL DEFAULT false,
    ADD COLUMN payroll_source_id uuid REFERENCES payroll_sources (id) ON DELETE SET NULL;

-- Conservative backfill: every existing collection balance is
-- UNCONFIRMED provenance. available_balance already excludes reserved
-- payout funds (DebitForPayout moved them to reserved/payable), so
-- completed payouts are not double-counted. Identified starts at 0.
INSERT INTO user_provenance_balances
    (user_id, identified_unconsumed_kobo, unconfirmed_unconsumed_kobo, deficit_kobo)
SELECT w.user_id, 0, w.available_balance, 0
FROM wallets w
WHERE w.type = 'collection'
ON CONFLICT (user_id) DO NOTHING;

-- +goose Down
-- Drops ONLY the 10C.1 objects. Existing Phase 1-9 schema and data are
-- untouched by the Up migration, and by this Down.
ALTER TABLE salary_schedules DROP COLUMN IF EXISTS payroll_source_id;
ALTER TABLE salary_schedules DROP COLUMN IF EXISTS allow_partial_distribution;
DROP TABLE IF EXISTS deposit_classification_events;
DROP TABLE IF EXISTS provenance_entries;
DROP TABLE IF EXISTS user_provenance_balances;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS payroll_source_id;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS classified_at;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS classification_reason;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS consumed_kobo;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS identified_kobo;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS narration;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS sender_fingerprint;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS sender_account_last4;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS sender_bank;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS sender_name;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS classification_status;
DROP INDEX IF EXISTS payroll_sources_user_provider_idx;
DROP TABLE IF EXISTS payroll_sources;
