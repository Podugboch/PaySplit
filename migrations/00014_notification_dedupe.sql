-- +goose Up
-- Phase 10C.5: durable deduplicated notifications. Optional dedupe_key
-- with a partial unique index: repeated emission of the same logical
-- notification (held deposit, confirmation, reversal, schedule skip)
-- collapses to one outbox row. NULL keys (legacy notifications) are
-- unaffected.

ALTER TABLE notifications ADD COLUMN dedupe_key text;
CREATE UNIQUE INDEX notifications_dedupe_uidx
    ON notifications (dedupe_key) WHERE dedupe_key IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS notifications_dedupe_uidx;
ALTER TABLE notifications DROP COLUMN IF EXISTS dedupe_key;
