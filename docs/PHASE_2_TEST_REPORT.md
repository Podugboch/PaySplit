# Phase 2 Test Report

Environment: Go 1.26.0, Linux amd64, embedded PostgreSQL (pgx/goose). Tests use mock HTTP servers (`fakePaystack`, `fakeBytid`) in `tests/harness_test.go`; **no real Paystack or Bytid sandbox calls** were made in this run.

## Commands and results

```
gofmt -l .          clean
go vet ./...        clean
go build ./...      ok
go test ./...       ok (all packages; integration suite ~60s)
go test -race ...   ok (Phase 1 + Phase 2 concurrency tests)
```

## Worker resilience

| Scenario | Test | Result |
|---|---|---|
| Worker crashes immediately after claiming | `TestWorkerCrashAfterClaimIsReclaimedAndFenced` | PASS |
| Original worker resumes after reclaim | same test: `Complete` returns `ErrLeaseLost` | PASS |
| Worker crashes during financial processing | `TestWorkerCrashDuringFinancialProcessingRecoversOnce` (1 transfer, 1 settlement) | PASS |
| Stale job recovery / expired lease | `ReclaimStale` assertions in both tests | PASS |
| Dead-letter recovery | `TestDeadLetterInspectionAndRecovery` (audited requeue) | PASS |
| Graceful shutdown / draining | `TestGracefulShutdownDrainsInFlight` | PASS |

## Webhook resilience

| Scenario | Test | Result |
|---|---|---|
| Durable async persistence | `TestWebhookPersistedThenProcessedAsynchronously` | PASS |
| Duplicate delivery | `TestDuplicateWebhookDelivery` | PASS |
| Out-of-order delivery | `TestOutOfOrderWebhookDelivery` | PASS |
| Persisted then application failure | `TestWebhookPersistenceWithApplicationFailure` | PASS |
| Database failure during processing | `TestWebhookDatabaseFailureIsRetryable` | PASS |
| Signature rejected before storage | `TestWebhookSignatureRejectedBeforeStorage` | PASS |
| Safe replay | `TestWebhookReplaySafety` | PASS |

## Deposit reconciliation and discrepancies

| Scenario | Test | Result |
|---|---|---|
| Missed salary webhook discovered by listing | `TestMissedDepositWebhookIsReconciled` | PASS |
| Duplicate discovery across restart | `TestDuplicateDepositDiscoveryDuringReconciliation` | PASS |
| Cursor recovery | `TestReconciliationCursorPersisted` | PASS |
| Unmatched deposit discrepancy (deduplicated) | `TestUnmatchedDepositCreatesDiscrepancy` | PASS |
| Admin review without ledger changes | `TestAdminDiscrepancyReview` | PASS |

## Phase 1 regressions

`TestProviderSuccessWithDroppedResponseSettlesOnce`, `TestAmbiguousOutcomeKeepsFundsReservedUntilVerified`, `TestLateSuccessWebhookAfterUnknownSettlesOnce`, `TestLateSuccessWebhookAfterFailureDoesNotRecredit`, `TestConcurrentProcessPayoutSubmitsOnce`, `TestConcurrentPayoutRetriesReserveOnce`, `TestConcurrentDepositProcessing`, `TestDuplicateSalaryWebhook`: **all PASS**.

## Migration verification

`TestMigrationsRollbackAndReapply` rolls the whole schema down to zero (exercising the `00005_resilience.sql` Down section) and re-applies it.

## Honest limitations

- All provider interactions are mocked; sandbox integration tests require real Paystack/Bytid credentials.
- "Database failure during webhook processing" is simulated by hiding a table, not by killing PostgreSQL.
- Distributed multi-process worker tests are not possible in this environment; concurrency is exercised in-process.
