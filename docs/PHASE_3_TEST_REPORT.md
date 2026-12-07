# Phase 3 Test Report

Environment: Go 1.26.0, Linux amd64, embedded PostgreSQL. Provider calls use mock HTTP servers (`fakePaystack`, `fakeBytid`) and the test-only fake gateway provider. **No real Paystack or Bytid sandbox calls were made.**

## Commands and actual results

```
gofmt -l .        clean
go vet ./...      clean
go build ./...    ok
go test ./...     ok (all packages; integration suite ~64s)
go test -race ... ok (tests + payment packages)
```

## Deposit attribution safety

Official Paystack documentation (Dedicated Virtual Accounts) shows the `charge.success` authorization object for DVA payments contains `channel: "dedicated_nuban"` and `receiver_bank_account_number`. A `customer_code` or email alone is therefore **not** authoritative.

| Scenario | Test | Result |
|---|---|---|
| Card payment by the same customer is not a salary deposit | `TestUnrelatedCustomerTransactionIsNotCredited` | PASS |
| Dedicated transfer to another account is not credited, discrepancy raised | `TestDedicatedTransferToOtherAccountIsNotCredited` | PASS |
| Webhook with card channel does not split, discrepancy raised | `TestUnrelatedWebhookChannelDoesNotSplit` | PASS |
| Webhook to another account does not split | `TestDedicatedWebhookToOtherAccountDoesNotSplit` | PASS |
| Genuine DVA webhook still credits and splits | `TestDedicatedWebhookToOwnAccountSplits` | PASS |
| Missed deposit reconciliation still works | `TestMissedDepositWebhookIsReconciled` | PASS |
| Duplicate discovery across restarts | `TestDuplicateDepositDiscoveryDuringReconciliation` | PASS |
| Unmatched deposit discrepancy (deduplicated) | `TestUnmatchedDepositCreatesDiscrepancy` | PASS |
| Admin discrepancy review, no ledger changes | `TestAdminDiscrepancyReview` | PASS |

## Gateway contract

| Scenario | Test | Result |
|---|---|---|
| Registration, duplicate rejection, lookup, default, capabilities | `gatewaytest.Contract` via `TestFakeProviderContract` | PASS |
| Unsupported capability is explicit | `TestRegistryUnsupportedCapability` | PASS |
| Error classification (400/401/403/408/429/5xx) | `TestErrorClassification` (gateway), `TestPaystackErrorClassification` | PASS |
| Ambiguous outcomes are never failures | `TestAmbiguityIsNeverAFailure`, `TestPaystackTransportErrorIsAmbiguous` | PASS |
| Status normalization preserves raw meaning | `TestNormalizationPreservesRawMeaning` | PASS |
| Paystack adapter passes the same contract | `TestPaystackAdapterContract` | PASS |
| Disabled provider is unavailable, not failed | `TestPaystackDisabledIsUnavailable` | PASS |

## Regression

All Phase 1 financial safety tests and Phase 2 worker/webhook/reconciliation tests pass unchanged. `TestMigrationsRollbackAndReapply` passes (no new migration was needed in Phase 3).

## Mocked vs. real

- Mocked: every provider interaction (HTTP test servers, fake gateway).
- Real sandbox: none in this phase. Real Paystack/Bytid sandbox integration requires credentials and is documented as a limitation.

## Known test limitations

- The fake gateway provider is not wired into the full application harness; business-logic independence is demonstrated at the contract/registry level plus the Paystack adapter.
- Race detection covers the concurrency-sensitive subset, not the whole suite.
