-- +goose Up
-- Phase 7: durable operational alerts. One OPEN row per (kind, entity)
-- (partial unique index) gives deduplication: repeated evaluations bump
-- occurrence_count/last_seen instead of flooding. Alerts auto-resolve when
-- their condition clears (evaluator) or manually via the admin API.

CREATE TABLE operational_alerts (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind             text NOT NULL,
    severity         text NOT NULL CHECK (severity IN ('warning', 'critical')),
    entity           text NOT NULL DEFAULT '',
    message          text NOT NULL DEFAULT '',
    status           text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    occurrence_count bigint NOT NULL DEFAULT 1,
    first_seen_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz NOT NULL DEFAULT now(),
    resolved_at      timestamptz,
    resolved_by      text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX operational_alerts_open_uidx
    ON operational_alerts (kind, entity) WHERE status = 'open';

CREATE INDEX operational_alerts_status_seen_idx
    ON operational_alerts (status, last_seen_at DESC);

-- +goose Down
DROP INDEX IF EXISTS operational_alerts_status_seen_idx;
DROP INDEX IF EXISTS operational_alerts_open_uidx;
DROP TABLE IF EXISTS operational_alerts;
