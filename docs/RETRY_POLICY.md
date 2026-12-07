# Retry Policy

Implementation: `internal/resilience/retry.go`, `internal/resilience/backoff.go`, integrated in `internal/payment/gateway/resilient.go`.

## What is retried

| Operation | Retried | Rationale |
|---|---|---|
| Verify transfer | yes | Read-only, idempotent |
| List/verify transactions | yes | Read-only |
| List banks / resolve account | yes | Read-only |
| Get virtual account | yes | Read-only |
| **Initiate transfer** | **no** | Financial write; ambiguity resolved by intent verification |
| **Provision virtual account** | **no** | Creates provider resources |
| **Register beneficiary** | **no** | Creates provider resources |
| Webhook verification/normalization | n/a | Local pure functions |

No write operation is retried in this phase. A write would only be retried if the provider's documentation established idempotency for it.

## Retry rules

- Only `ProviderError.Retryable()` kinds retry: `rate_limited`, `provider_unavailable`, `network_timeout`.
- Unclassified errors are never retried.
- `Retry-After` (seconds or HTTP date, parsed by the Paystack client) overrides the computed delay.
- Bounds: `PROVIDER_RETRY_MAX_ATTEMPTS`, `PROVIDER_RETRY_MAX_DELAY`, `PROVIDER_RETRY_MAX_TOTAL`.
- Delays: exponential from `PROVIDER_RETRY_INITIAL_DELAY` doubling to `PROVIDER_RETRY_MAX_DELAY`, with up to 20% jitter.
- Context cancellation stops retries immediately.
- A retry budget (`PROVIDER_RETRY_BUDGET`) is consumed per retry and refilled on success; exhaustion returns `ErrRetryBudgetExhausted` joined with the last error.

## Safety guarantees

1. Exhausted retries return the last error unchanged: an ambiguous outcome stays ambiguous (`unknown` intent, funds reserved).
2. The intent state machine, not the retry layer, decides whether funds are released: only an authoritative terminal failure does that.
3. Retries of reads cannot move money.
4. Retry storms are bounded by the budget, jitter and total-duration limits.

## Tests

`TestRetryPolicyRetriesReadOnlyAndHonorsRetryAfter`, `TestRetryBudgetExhaustion`, `TestRetryPolicyStopsOnNonRetryableAndContext`, `TestTransferWritesAreNotRetried`, `TestReadOnlyCallsAreRetried`, `TestBackoffExponentialAndJitter`.
