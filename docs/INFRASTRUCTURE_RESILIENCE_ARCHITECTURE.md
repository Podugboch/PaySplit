# Infrastructure Resilience Architecture (Phase 7)

Date: 2026-12-06 · Builds on the Phase 1–6 foundations (durable job queue
with leases/fencing, payment intents, provider circuit breakers, health
monitoring, idempotency). No Redis or paid infrastructure is used; all
coordination state lives in PostgreSQL, the one system every instance
already shares.

## Process model

- **API** (`cmd/api`): stateless HTTP service. All shared state (rate
  limits, circuit breakers, jobs, alerts) is in PostgreSQL. Graceful
  shutdown drains HTTP handlers (`SHUTDOWN_TIMEOUT`).
- **Worker** (`cmd/worker`): job runner (concurrency-configured) plus
  periodic loops: scheduler claims, lease reclamation, webhook requeue,
  payout/deposit reconciliation, notification delivery, provider health
  probes, and the ops-alert evaluator.
- Either process can run on any instance count; coordination below makes
  duplicate execution structurally impossible rather than unlikely.

## Distributed coordination (implemented)

| Concern | Mechanism |
|---|---|
| Rate limiting | PostgreSQL fixed-window counters (`rate_limit_buckets`, migration 00011), atomic upsert per key; fails closed (503) when the store is unavailable. Key = authenticated user id, else client IP (`internal/middleware/dbratelimit.go`). |
| Circuit breakers | Shared state in `circuit_breaker_state` (migration 00011) via `resilience.BreakerStore`/`PGStore`: atomic failure/success counters, CAS open/half-open/close transitions, single-claim half-open probe (30s claim window). Store errors fall back to local in-memory logic (documented degraded mode). |
| Scheduler | Due schedules are claimed with `FOR UPDATE SKIP LOCKED` and advanced in the same transaction that enqueues the job (`scheduler.RunDue`) — concurrent instances cannot double-fire an occurrence. Enqueue uses `database.RetryTx` (serialization/deadlock retry). |
| Job execution | `FOR UPDATE SKIP LOCKED` claims, lease + heartbeat renewal, fencing tokens on every completion/failure write, stale-lease reclamation, exponential backoff with jitter, dead-letter after max attempts with controlled replay (`worker.Queue`). Handler execution is bounded by `WORKER_JOB_TIMEOUT`. |
| Migrations | `pg_advisory_lock` serializes goose runs across API/worker racing on startup (`database.Migrate`). |
| Idempotency | HTTP idempotency keys, provider attempt references, ledger entry references, webhook event dedupe, deposit `(provider, reference)` conflicts — unchanged from Phases 1–6. |

## Database resilience

- Pool: env-sized (`DB_MAX_CONNS`/`DB_MIN_CONNS`), conn lifetime/idle
  recycling, 30s health checks, per-connection `statement_timeout`
  (`DB_STATEMENT_TIMEOUT`, default 30s).
- Transactions: `WithTx` (rollback on error/panic); `RetryTx` retries
  only serialization failures/deadlocks/lock timeouts (whole-transaction
  rollback semantics). **External financial writes are never inside a
  retry loop** — provider calls happen outside DB transactions after the
  attempt is persisted, exactly as before.
- Readiness: `/readyz` pings the DB with a 3s timeout; `/healthz` is
  process-only liveness. Migration version is exposed on the admin
  health view.

## Financial safety invariants preserved

Post-submission failover remains disabled; ambiguous outcomes stay with
the original provider; ledger entries remain immutable append-only with
idempotency keys; KYC tier/fingerprint/binding gates from the KYC
remediation are untouched by infrastructure changes (tier is read from
the DB per operation, so stale tokens cannot bypass downgrades).

## Known limits (honest)

- Circuit-breaker shared counters are updated per recorded outcome; under
  very high concurrency the failure count is exact (atomic SQL), but
  `HalfOpenMax > 1` probe-slot semantics degrade to the local limiter
  after the shared half-open transition (production config uses 1).
- Rate limiting is fixed-window (approximates token bucket): bursts at
  window boundaries can reach ~2× the configured burst.
- Single PostgreSQL is the coordination store — its availability bounds
  the system's; there is no multi-region failover (see
  DEPLOYMENT_ARCHITECTURE.md free-tier notes).
