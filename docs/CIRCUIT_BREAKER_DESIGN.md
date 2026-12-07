# Circuit Breaker Design

Implementation: `internal/resilience/breaker.go`.

## States

```
            failure threshold
  closed --------------------------> open
    ^                                 |
    |   success threshold             | recovery period elapsed
    |                                 v
  half-open <-------------------------+
    |  (limited probes)
    |  probe failed
    +--------------------------------> open
```

- **Closed**: requests flow. Consecutive counted failures open the circuit at `BREAKER_FAILURE_THRESHOLD`.
- **Open**: requests are rejected locally with `provider_unavailable`; the provider is not called. After `BREAKER_RECOVERY_PERIOD` the breaker moves to half-open.
- **Half-open**: at most `BREAKER_HALF_OPEN_MAX` concurrent probes. `BREAKER_SUCCESS_THRESHOLD` consecutive successes close it; one failed probe reopens it.

## Counting rules

Counted as provider failure: transport errors, timeouts, HTTP 5xx mapped to ambiguous/unavailable, 429, and other availability errors.

Not counted: 400/422 validation errors, 401/403 configuration errors, insufficient provider funding, and authoritative business rejections. This prevents a customer's invalid account number from disabling transfers for everyone.

## Concurrency

All state is guarded by a mutex. Probe slots are reserved in `Allow()` and released in `Record()`. The breaker is safe under concurrent workers (test: `TestBreakerConcurrentAccess`, `TestConcurrentBreakerAccess`).

## Independence

`resilience.Breakers` keeps a separate `Breaker` per operation category. A blocked transfer-initiation circuit does not affect:
- transfer verification and reconciliation,
- transaction listing/verification (deposit reconciliation),
- webhook verification and normalization.

Test evidence: `TestWebhookIngestionDuringOpenCircuit`, `TestLateSuccessWebhookDuringProviderDowntime`, `TestCircuitOpensBlocksAndRecovers`.

## Observability

Every transition invokes a callback that increments the metrics counter and logs `circuit_breaker_transition` with provider, from, to and reason. `GET /v1/admin/providers` exposes each breaker's state, failure count, open timestamp and recovery period.

## Limitations

- State is per process, not shared across instances.
- The breaker does not cancel an in-flight request when it opens.
