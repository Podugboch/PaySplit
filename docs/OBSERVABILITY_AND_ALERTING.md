# Observability and Alerting (Phase 7)

Date: 2026-12-06 · Implementation: `internal/opsalerts`,
`internal/app/health.go`, structured logging via `slog` (existing),
resilience metrics registry (existing in-process counters).

## Surfaces

| Surface | Audience | Contents |
|---|---|---|
| `GET /healthz` | public/load-balancer | process liveness only |
| `GET /readyz` | public/load-balancer | DB ping (3s timeout) |
| `GET /v1/admin/health` | **admin only** | DB + pool stats + goose version; queue by-status + oldest pending age; provider health + breaker states; payment intents by state; webhook pending/failed counts; latest reconciliation runs; open discrepancies; per-provider funding age/freshness; open alert counts |
| `GET /v1/admin/alerts` | **admin only** | Durable alerts (filter `?status=`) |
| `POST /v1/admin/alerts/{id}/resolve` | **admin only** | Manual resolution (actor recorded) |
| Logs | operators | Structured JSON/text by level; request IDs and `request_id` correlation on every HTTP log line; job logs carry job/worker/fencing context where relevant |

No health or log surface emits passwords, tokens, API keys, full
BVN/NIN values, biometric data, or provider payloads (error summaries
are kind-only by existing design).

## Alert evaluation

The worker evaluates conditions every minute
(`Store.Evaluate`, `internal/opsalerts/evaluate.go`):

| Kind | Severity | Condition |
|---|---|---|
| `db_down` | critical | DB ping fails |
| `provider_unavailable` / `provider_degraded` | critical/warning | Health monitor status per provider |
| `stuck_intents` | critical | unknown/submitted intents older than 15m |
| `critical_discrepancies` | critical | open critical financial discrepancies |
| `queue_backlog` | warning | queued+running jobs > 1000 |
| `dead_letter_jobs` | warning | any `dead` jobs |
| `webhook_failures` | warning | >10 failed webhooks in last hour |
| `reconciliation_failure` | critical | latest run failed (per kind: payouts/deposits) |
| `funding_stale` | warning | with routing enabled: secondary funding unknown or older than 2× freshness TTL |

Deduplication: one open row per `(kind, entity)` (partial unique index);
repeats bump `occurrence_count`/`last_seen_at`. Firing dispatches one
POST to `OPS_ALERT_WEBHOOK_URL` (if configured) with kind/severity/entity/
message — delivery failures are logged, never fatal. Logs always carry
`operational_alert_fired` at Error level as the no-webhook fallback.
Cleared conditions auto-resolve on the next evaluation.

## Limitations (explicit)

- The evaluator runs **in the worker process**: if all workers are down,
  no new alerts fire (the existing `worker_started`/heartbeat logs and
  external uptime checks on `/readyz` remain the dead-man's-switch).
  External uptime monitoring on `/healthz` is recommended.
- Alert delivery is webhook-or-log only; there is no email/pager routing
  for *operations* alerts (the notification service is user-facing).
- Provider health is probe-based connectivity evidence, not payout
  capability proof (by design since Phase 6).
- Metrics are counters in process memory (resilience registry); durable
  alert/health views above are the source of truth across restarts.
