# Financial Integrity Test Report (Phase 8)

Date: 2026-12-07. All tests below ran in the final full-suite PASS
(`go test ./... -count=1`, 2026-12-07) against isolated embedded
PostgreSQL with fake providers. No real money, no provider transfers.

## Invariants asserted

1. **Ledger always balances** — double-entry debits ≡ credits;
   `ledger.Reconcile` reports no drift. The harness asserts this after
   financial flows (`requireLedgerBalanced`), and financial suites call
   it explicitly (`TestLedgerInvariants`, crash-recovery close-out).
2. **Money is integer kobo** — `int64` end-to-end; Naira↔kobo
   round-trip and basis-point percentage math are unit-tested with
   rejection of invalid inputs (`TestNairaRoundTrip`, `TestPercentBps*`,
   `TestSubNeverNegative`).
3. **Split conservation** — allocations + remainder ≡ incoming amount
   for fixed, percentage, combined, and savings rules, including
   rounding (`TestRoundingKeepsRemainder`, `TestConservationProperty`,
   `TestFixedAmounts`, `TestPercentageSplits`, `TestMixedPriorityOrder`,
   `TestSavingsAllocation`, tiny-percentage-to-zero, over-allocation
   rejections). Input-order independence is asserted
   (`TestDeterministicRegardlessOfInputOrder`).
4. **Exactly-once settlement** — each payout settles to the ledger
   exactly once (`payout_settle:<id>` count = 1 asserted in
   `TestProcessCrashRecovery` scenarios A/B after real SIGKILL +
   restart), duplicate deposit webhooks credit once
   (`TestDuplicateSalaryWebhook`), and concurrent deposit processing
   credits once (`TestConcurrentDepositProcessing`).
5. **No double-spend under concurrency** — concurrent payout retries
   reserve/debit/submit once (`TestConcurrentPayoutRetriesReserveOnce`,
   `TestConcurrentRetriesDebitAndSubmitOnce` — exactly 1 success),
   concurrent workers submit a transfer once
   (`TestConcurrentProcessPayoutSubmitsOnce`,
   `TestRoutingConcurrentWorkersSubmitOnce`), two worker instances
   process a deposit once (Phase 7).
6. **Insufficient funds and tier gates** — over-balance execution fails
   closed (`TestInsufficientFunds`); unverified/low-tier users cannot
   disburse/provision (`TestUnverifiedUserCannotDisburse` + KYC
   ownership suites).
7. **Idempotent money movement** — manual execution and payout retry
   replay safely (`TestManualExecutionIdempotency`,
   `TestPayoutRetryWithIdempotency`, `TestVirtualAccountProvisioningAndIdempotency`).
8. **Ambiguous provider outcomes never double-pay** — dropped-response
   and envelope-failure outcomes stay `unknown` with funds reserved;
   verification (never resubmission) resolves them; contradictory
   evidence blocks further submission (`tests/f3_regression_test.go`,
   routing suites asserting external submission counts).
9. **Recovery preserves balances** — after worker SIGKILL at submission
   and at claim, restart completes payouts with exactly one provider
   submission each and a balanced ledger (real-process test, 74.19s in
   final run). After API SIGKILL/restart and DB SIGKILL/restart,
   accounts/data are intact (Phase 8 process tests).
10. **Rollback atomicity** — wallet/ledger/payout writes are
    transactional; failed validations in split/payout suites leave no
    partial postings (asserted via post-state balances in those suites).

## Phase 8-specific financial observations

- Load test ran **no financial operations** by design; it re-asserted
  ledger balance at close-out and demonstrated beneficiary duplicate
  protection (1/20 accepted) relevant to payout-destination integrity.
- No manual credits, no fabricated deposits/transfers: every credit in
  these tests flows through the same webhook→verify→ledger path as
  production code, against fake providers.
- Rounding/residual behavior is deterministic: percentage floors are
  computed in basis points, the residual stays in the collection
  wallet (remainder handling), and property tests assert conservation
  across randomized rule shapes in `internal/split`.

## Verdict

Financial integrity controls are **verified** at the automated level:
balanced double-entry ledger, integer precision, split conservation,
exactly-once credit/settlement under duplicates, concurrency, and
process crashes. Remaining financial risk is **external**, not
code-level: live Monnify disbursement/MFA acceptance and the simulated
salary deposit are still blocked (see KNOWN_ISSUES_AND_BLOCKERS), so
end-to-end real-provider money movement remains unproven in sandbox.
