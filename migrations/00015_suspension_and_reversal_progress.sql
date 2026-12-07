-- +goose Up
-- Phase 10D.1: durable DB-coordinated global suspension + periodic
-- reversal-verification progress tracking. Additive only.

CREATE TABLE system_controls (
    key        text PRIMARY KEY,
    suspended  boolean NOT NULL DEFAULT false,
    reason     text NOT NULL DEFAULT '',
    updated_by text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO system_controls (key, suspended, reason, updated_by)
VALUES ('auto_distribution_suspended', false, '', 'migration:00015')
ON CONFLICT (key) DO NOTHING;

ALTER TABLE salary_deposits
    ADD COLUMN reversal_checked_at timestamptz,
    ADD COLUMN reversal_check_attempts integer NOT NULL DEFAULT 0;
CREATE INDEX salary_deposits_reversal_check_idx
    ON salary_deposits (reversal_checked_at NULLS FIRST, created_at)
    WHERE classification_status = 'salary_eligible';

-- +goose Down
DROP INDEX IF EXISTS salary_deposits_reversal_check_idx;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS reversal_check_attempts;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS reversal_checked_at;
DROP TABLE IF EXISTS system_controls;
