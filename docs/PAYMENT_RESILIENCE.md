# Payment Resilience

Phase 4 adds a reusable resilience layer (`internal/resilience`) integrated with the provider-neutral gateway (`internal/payment/gateway/resilient.go`).

## Components

| Component | File | Purpose |
|---|---|---|
| Circuit breaker | `internal/resilience/breaker.go` | Per-operation breakers with closed/open/half-open states |
| Backoff | `internal/resilience/backoff.go` | Exponential delays with jitter and Retry-After parsing |
| Retry budget | `internal/resilience/retry.go` | Caps retries so failures cannot amplify |
| Retry policy | `internal/resilience/retry.go` | Bounded retries with classification, context and total-duration limits |
| Health monitor | `internal/resilience/health.go` | Cached provider probes with failure/latency tracking |
| Metrics | `internal/resilience/metrics.go` | Counters for requests, retries, breaker transitions, unknown outcomes |

## Gateway integration

`gateway.ResilientProvider` wraps the Paystack adapter:

- Independent breakers per operation category: `virtual_accounts`, `virtual_account_lookup`, `bank_directory`, `account_resolution`, `beneficiary_registration`, `transfer_initiation`, `transfer_verification`, `transaction_listing`, `transaction_verification`, `health`.
- Read-only calls (`VerifyTransfer`, `ListTransactions`, `VerifyTransaction`, `ListBanks`, `ResolveAccount`, `GetVirtualAccount`) retry with backoff + jitter and honor `Retry-After`.
- Financial writes (`InitiateTransfer`, `ProvisionVirtualAccount`, `RegisterBeneficiary`) are executed **at most once** per call. Transfer ambiguity is handled by the payment intent state machine from Phase 1, never by blind retries.
- Webhook verification and normalization bypass breakers entirely, so ingestion stays durable during provider downtime.

## Failure semantics

- Breakers count only availability failures: `provider_unavailable`, `ambiguous_outcome`, `network_timeout`, `rate_limited`, plus unclassified transport errors.
- Business rejections (`invalid_request`, `authentication`, `terminal_failure`, `insufficient_funding`) are recorded as successes for breaker purposes: a customer error is not provider downtime.
- An open breaker returns `ProviderError{Kind: provider_unavailable}`; nothing is sent to the provider.
- Retry exhaustion returns the last error unchanged. An ambiguous outcome is never converted into a failure.

## Application health separation

| Signal | Endpoint | Behavior |
|---|---|---|
| Liveness | `GET /healthz` | Static OK; never depends on providers |
| Database readiness | `GET /readyz` | Database ping only |
| Worker availability | `GET /v1/admin/providers` | Active workers and last heartbeat from jobs |
| Provider availability | `GET /v1/admin/providers` | Cached health per provider |
| Degraded financial capabilities | `GET /v1/admin/providers` | Breaker states, unknown outcomes, pending reconciliation, open discrepancies |

A payment provider outage never restarts or fails the application.

## Operational limitations

- Metrics are in-process (per API/worker instance), not aggregated; no Prometheus dependency is added.
- Breaker state is per process: each API/worker instance has independent breakers.
- Health probes use Paystack's bank directory (documented, non-mutating); they prove connectivity and authentication, not every capability.
- The admin provider endpoint requires an authenticated admin (role `admin`).
