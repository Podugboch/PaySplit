-- +goose Up
-- Phase 2: worker leases/fencing, durable async webhooks, deposit
-- reconciliation cursors and financial discrepancy records. All additive.

-- --- Worker leases, heartbeats and fencing -------------------------------
ALTER TABLE jobs
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN heartbeat_at     timestamptz,
    ADD COLUMN fencing_token    bigint NOT NULL DEFAULT 0;

CREATE INDEX jobs_lease_idx ON jobs (lease_expires_at) WHERE status = 'running';

CREATE TABLE job_events (
    id            bigserial PRIMARY KEY,
    job_id        uuid NOT NULL REFERENCES jobs (id) ON DELETE RESTRICT,
    event         text NOT NULL,
    worker_id     text,
    fencing_token bigint,
    detail        text,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX job_events_job_idx ON job_events (job_id, created_at);

CREATE TRIGGER job_events_immutable
    BEFORE UPDATE OR DELETE ON job_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- --- Durable inbound webhooks --------------------------------------------
ALTER TABLE webhook_events
    ADD COLUMN payload    jsonb,
    ADD COLUMN attempts   integer NOT NULL DEFAULT 0,
    ADD COLUMN job_id     uuid REFERENCES jobs (id),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX webhook_events_status_idx ON webhook_events (status, updated_at);

-- --- Deposit reconciliation progress -------------------------------------
CREATE TABLE reconciliation_cursors (
    name       text PRIMARY KEY,
    cursor     timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reconciliation_runs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind             text NOT NULL,
    started_at       timestamptz NOT NULL DEFAULT now(),
    finished_at      timestamptz,
    status           text NOT NULL DEFAULT 'running'
                     CHECK (status IN ('running', 'completed', 'failed')),
    items_scanned    integer NOT NULL DEFAULT 0,
    items_reconciled integer NOT NULL DEFAULT 0,
    discrepancies    integer NOT NULL DEFAULT 0,
    error            text
);
CREATE INDEX reconciliation_runs_kind_idx ON reconciliation_runs (kind, started_at DESC);

-- --- Financial discrepancies ---------------------------------------------
CREATE TABLE financial_discrepancies (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind        text NOT NULL,
    entity      text NOT NULL,
    entity_id   text NOT NULL DEFAULT '',
    reference   text,
    severity    text NOT NULL DEFAULT 'high' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'ignored')),
    detail      text NOT NULL,
    detected_at timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz,
    resolution  text,
    UNIQUE (kind, entity, entity_id)
);
CREATE INDEX financial_discrepancies_open_idx
    ON financial_discrepancies (status, detected_at) WHERE status = 'open';

CREATE TABLE discrepancy_events (
    id              bigserial PRIMARY KEY,
    discrepancy_id  uuid NOT NULL REFERENCES financial_discrepancies (id) ON DELETE RESTRICT,
    actor           text NOT NULL,
    action          text NOT NULL,
    detail          text,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER discrepancy_events_immutable
    BEFORE UPDATE OR DELETE ON discrepancy_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- +goose Down
DROP TRIGGER IF EXISTS discrepancy_events_immutable ON discrepancy_events;
DROP TABLE IF EXISTS discrepancy_events;
DROP TABLE IF EXISTS financial_discrepancies;
DROP TABLE IF EXISTS reconciliation_runs;
DROP TABLE IF EXISTS reconciliation_cursors;
DROP INDEX IF EXISTS webhook_events_status_idx;
ALTER TABLE webhook_events DROP COLUMN IF EXISTS updated_at;
ALTER TABLE webhook_events DROP COLUMN IF EXISTS job_id;
ALTER TABLE webhook_events DROP COLUMN IF EXISTS attempts;
ALTER TABLE webhook_events DROP COLUMN IF EXISTS payload;
DROP TRIGGER IF EXISTS job_events_immutable ON job_events;
DROP TABLE IF EXISTS job_events;
DROP INDEX IF EXISTS jobs_lease_idx;
ALTER TABLE jobs DROP COLUMN IF EXISTS fencing_token;
ALTER TABLE jobs DROP COLUMN IF EXISTS heartbeat_at;
ALTER TABLE jobs DROP COLUMN IF EXISTS lease_expires_at;
