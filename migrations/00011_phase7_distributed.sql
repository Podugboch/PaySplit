-- +goose Up
-- Phase 7: distributed coordination state.
-- rate_limit_buckets backs the PostgreSQL rate limiter shared across API
-- instances (fixed-window counters; old windows are pruned opportunistically).
-- circuit_breaker_state shares provider circuit-breaker state across
-- instances so one instance's failure signals protect all instances.
-- Both are operational state only — no financial data lives here.

CREATE TABLE rate_limit_buckets (
    key          text NOT NULL,
    window_start timestamptz NOT NULL,
    count        bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (key, window_start)
);

CREATE TABLE circuit_breaker_state (
    provider          text NOT NULL,
    operation         text NOT NULL,
    state             text NOT NULL DEFAULT 'closed' CHECK (state IN ('closed', 'open', 'half_open')),
    failures          integer NOT NULL DEFAULT 0,
    successes         integer NOT NULL DEFAULT 0,
    opened_until      timestamptz,
    probe_claimed_at  timestamptz,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, operation)
);

-- +goose Down
DROP TABLE IF EXISTS circuit_breaker_state;
DROP TABLE IF EXISTS rate_limit_buckets;
