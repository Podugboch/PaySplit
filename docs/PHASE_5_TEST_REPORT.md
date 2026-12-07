# Phase 5 Test Report

> **Correction — 2026-12-06 remediation (supersedes the classification above):**
> Real Monnify sandbox credentials ARE now configured (test keys). Read-only
> capabilities are genuinely sandbox-verified: Monnify authentication, bank
> listing (374 banks) and wallet balance; Paystack authentication, balance
> and bank listing (299). Reserved-account creation/get/list were verified by
> direct API probes in the Phase 5 completion session. Still NOT sandbox-
> verified: Monnify account resolution (sandbox rejects all probed accounts),
> funded deposits, transfers/MFA (disbursement approval pending), and real
> signed webhook delivery. The F3/F1/F2/F4 remediation (see
> docs/PHASE_5_6_FINAL_AUDIT.md and docs/PHASE_5_6_REMEDIATION_REPORT.md)
> fixed post-submission failover classification, the app-level Monnify
> collection workflow, beneficiary bank mappings, and evidence-based
> verification — all mock/integration-tested, none of which converts mock
> evidence into sandbox evidence. Phase 5 acceptance remains **pending**
> (docs/PHASE_5_FINAL_ACCEPTANCE.md).

Environment: Go 1.26.0, Linux amd64, embedded PostgreSQL, mock HTTP servers. **No real sandbox calls**: Monnify sandbox credentials were not available.

## Commands and actual results

```
gofmt -l .        clean
go vet ./...      clean
go build ./...    ok
go test ./...     ok (all packages; integration suite ~71s)
go test -race ... ok (payment, resilience, concurrency-sensitive integration tests)
```

## Monnify adapter (mocked HTTP server)

All tests in `internal/payment/monnify/adapter_test.go`: authentication and token caching, invalid credentials, missing credentials, bank account resolution, explicit bank-listing unsupported, reserved-account identity requirement, provisioning, exact kobo→naira conversion, transfer destination requirement, status normalization (including `PENDING_AUTHORIZATION` as processing), dropped-response ambiguity, rate limit with Retry-After, webhook signature, unsigned webhook policy (default/sandbox/production), normalization, kobo/naira round trip. **All PASS.**

## Monnify webhook pipeline (mocked provider)

`tests/monnify_test.go` against the real application and database:

| Scenario | Result |
|---|---|
| Signed deposit webhook, delivered twice → one deposit, one credit | PASS |
| Unsigned webhook rejected (401) | PASS |
| Unknown reserved account quarantined as discrepancy, no credit | PASS |
| Amount mismatch between event and verified transaction → no credit | PASS |

## Provider registry and isolation

- Monnify registers only with credentials; Paystack remains default.
- Provider-specific references are resolved per provider (`Registry.Ownership`, `GetIntentByAttemptReference(provider, reference)`).
- Existing Paystack tests all pass unchanged.

## Regression

All Phase 1–4 tests pass, including financial safety, worker/webhook resilience, attribution, gateway contract, circuit breaker and retry suites. `TestMigrationsRollbackAndReapply` covers `00006_multi_provider.sql` rollback and re-apply.

## Mocked vs real

- Mocked: everything.
- Real sandbox: **blocked** (see `docs/SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md`).

## Known limitations

- Monnify API reference is interactive; endpoint paths rely on Monnify's official Go wrapper.
- Bank listing is unsupported for Monnify.
- Webhook signature construction has a documentation ambiguity; HMAC-SHA512 implemented.
- No failover/routing (Phase 6).
