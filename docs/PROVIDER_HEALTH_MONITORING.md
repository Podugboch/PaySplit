# Provider Health Monitoring

Implementation: `internal/resilience/health.go`, probe wiring in `internal/app/app.go` (`CheckProviders`) and `cmd/worker/main.go`.

## Statuses

| Status | Meaning |
|---|---|
| `healthy` | Last probe succeeded |
| `degraded` | One consecutive failure |
| `unavailable` | Two or more consecutive failures |
| `unknown` | No probe yet |

Tracked per provider: last success, last failure, consecutive failures, latency, last error (classification text only), checked-at timestamp, and capability-specific availability.

## Probe

- Paystack: `Adapter.CheckHealth` performs an authenticated bank-directory request (`GET /bank`). It is documented, read-only and never initiates payments, creates accounts or modifies financial records.
- Probes run on `PROVIDER_HEALTH_INTERVAL` from the worker maintenance loop and results are cached for `PROVIDER_HEALTH_CACHE_TTL`, bounding external API usage.
- Each probe has `PROVIDER_HEALTH_TIMEOUT`.
- A successful probe proves connectivity/authentication only. It is **not** treated as proof that transfers, dedicated accounts or webhooks work; capability availability is reported separately.

## Exposure

`GET /v1/admin/providers` (admin only) returns:

- registered providers and the default,
- declared capabilities,
- cached health per provider,
- circuit breaker states per operation,
- worker availability (`active_workers`, `last_heartbeat`),
- retry/request metrics, unknown outcomes, pending reconciliation and unresolved discrepancies.

It never returns API keys, authorization headers, customer data or raw provider responses.

## Recovery procedure

1. Inspect `GET /v1/admin/providers` for breaker and health state.
2. Confirm provider status from the Paystack dashboard (outside PaySplit).
3. Breakers recover automatically after `BREAKER_RECOVERY_PERIOD` with successful half-open probes.
4. Unknown payment intents are reconciled automatically by the worker; never mark them failed manually without authoritative provider evidence.
5. Discrepancies are reviewed at `GET /v1/admin/discrepancies` and resolved (review only) at `POST /v1/admin/discrepancies/{id}/resolve`.

## Limitations

- Per-process health and breaker state.
- No external alerting channel; alerts are structured logs and persisted discrepancies.
