# Phase 10C.4 Implementation Report — Financial Lifecycle Integration

Date: 2026-12-07. Checkpoint: `~/paysplit-checkpoints/phase10c4-20261207/`
(restore verified, `.env` byte-identical). Baseline targeted tests PASS
before changes. Active database never touched; fake providers only.
Failover disabled, MFA enabled — untouched. **V1/V2 remain release
blockers until Phase 10D acceptance** (this stage integrates the
lifecycle; it does not by itself close the release gate).

## Changed files

| File | Change |
|---|---|
| `internal/wallet/service.go` | **New `ReverseDepositCredit`** — compensating ledger posting (wallet debit / clearing credit) + projection decrement, mirroring `CreditDeposit` inversely |
| `internal/salaryid/detector.go` | **New.** Conservative reversal detector: exact `reversed`/`reversal`/`charge_reversed` on a *verified* record → Verified; anything reversal-like else → incident-only; webhook events → incident-only |
| `internal/salaryid/activation.go` | **New.** Read-only activation reconciliation report per user (counters vs entries, coverage gap vs wallet, outstanding reservations) — never adjusts anything |
| `internal/salaryid/service.go` | `LockBalances`/`AvailableForBucket`/`DepositConsumedTotal` exports; `Consume` gains documented aggregate fallback for general unconfirmed (historical backfill pool) only; `RestoreAmount` (partial, entry-linked) generalized from `RestoreConsumption` |
| `internal/salaryid/restore.go` | `RestoreForExecution` (from 10C.3, unchanged API) |
| `internal/salaryid/classify.go` | `EnrichAndClassify` returns the verified record for detector use |
| `internal/payout/reversal.go` | **New.** `HandleVerifiedDepositReversal` (compensating ledger + provenance reversal + deficit + incident + notification, one RetryTx) and `ReportUnverifiedReversalEvidence` (incident only, zero debits); `distributionSuspended` (deficit gate) |
| `internal/payout/service.go` | Manual selection (`salaryid.ManualSelection`: deposit/profile scopes, ownership + boundary enforced in-tx); deficit suspension in `ProcessSalaryDeposit` (fresh + re-drive); provenance restore hooks on **all three** `ReversePayout` paths; retry re-consume of original provenance; `RetryTx` on fail/retry paths |
| `internal/webhook/service.go`, `internal/webhook/monnify.go` | Reversal-like webhook events → unverified-evidence incident, never debits |
| `internal/app/app.go` | Classify job runs the detector on the verified record: exact-reversed → verified handling; fuzzy → incident |
| `docs/openapi.yaml` | `AmountRequest` gains `salary_deposit_id` / `payroll_source_id` (manual execution only) |
| `tests/salaryid_lifecycle_test.go` | **New.** Selection, boundary, failure-restore/retry, ambiguous-reserved, verified reversals (pre/post distribution + duplicate), unverified incident, concurrent manuals, activation report |
| `tests/salaryid/detector_test.go` (`internal/salaryid/detector_test.go`) | **New.** Detector decision table (pure) |

No existing test assertions were weakened. Setup-only adaptations from
10C.3 (owner-confirm steps in legacy setups) remain as they were.

## Lifecycle coverage — every collection-wallet mutation audited

| Mutation site | Provenance counterpart (10C.4 state) |
|---|---|
| `CreditDeposit` (deposit credit) | `credit_unconfirmed` entry at record time (10C.2, same tx as insert; wallet credit posts in process job — interim divergence is reported, not hidden, see gaps) |
| `Transfer` savings leg (split `Execute`) | Consumed as part of execution moved-amount (10C.3) |
| `DebitForPayout` at creation | Consumed at execution (10C.3) |
| `DebitForPayout` at retry | Re-consumes restored original provenance (10C.3 hook, verified in L2) |
| `ReversePayout` ×3 (fail, provider-reversed, routed fail) | `RestoreForExecution` mirrors original entries (10C.3 hooks, verified L2) |
| `SettlePayout` | No collection mutation (payable→clearing); consumption already recorded at reserve; ambiguous outcomes stay consumed until terminal (L3) |
| `ReverseDepositCredit` (new) | Paired with `ReversalDebit` provenance entries in `HandleVerifiedDepositReversal` |
| `Provision`, `AdjustProjection` | Zero-balance creation / internal-only helper — no provenance impact |

## Reconciliation invariants (verified by tests)

- Counter ≡ entry sums per bucket; per-deposit `consumed_kobo` ≡
  consumption−restore entries; activation coverage gap
  `(identified+unconfirmed−deficit) − available` = 0 in fully-wired
  flows (asserted via `ReconcileProvenance` in every lifecycle test and
  the activation report in L7).
- Restore/retry: failure → full restore to original deposit/bucket/
  profile; retry re-consumes exactly once; duplicate restore/retry are
  no-ops (UNIQUE references + status gates).
- Reversals: pre-distribution reversal debits the bucket cleanly
  (wallet re-cr credit blocked by `held_reversed` guard in
  `ProcessSalaryDeposit`); post-distribution reversal debits available
  wallet balance, remainder becomes deficit, incident + notification +
  automation suspension while deficit > 0; subsequent allocation covers
  deficit first. Duplicate verified reversal is a no-op.
- Manual selection boundaries: selected-deposit execution cannot exceed
  that deposit's provenance (fails closed, counters unchanged);
  profile execution cannot touch other profiles' identified funds.

## Test results (actual, 2026-12-07)

- New `TestSalaryIdLifecycle` (8 tests incl. subtests): **PASS** —
  manual deposit/profile selection with mixed balances, selection
  boundary rejection, failure-restore→retry exactly-once, ambiguous
  stays reserved then settles, verified reversals (before/after
  distribution, duplicate no-op, deficit cover), unverified incident
  debits nothing, 4-way concurrent manuals, activation report
  (healthy vs drift user, read-only).
- Detector unit tests: **PASS** (exact/fuzzy/unverified matrix).
- `go test -race ./internal/salaryid/` and `-race ./tests/ -run TestSalaryId`:
  **PASS**.
- Real-process crash recovery (`PAYSplit_PROCESS_CRASH_TEST=1`): **PASS** (75.1s).
- **Full suite** `go test ./... -count=1`: **PASS** on re-run (all
  packages; tests 212.5s). Disclosure: the first full run hit one flake
  in `TestPhase7DBRateLimiterSharedAcrossInstances` (passes 3× isolated
  and on the full re-run; fixed-window boundary timing under load —
  pre-existing known trade-off, unrelated paths).
- `go vet ./...` clean, `gofmt` clean.

## Unresolved provider limitations

- **Monnify sender evidence (S4/B1):** adapter maps name/description
  only; no sender-account field exists in the documented responses we
  consume, so no fingerprint can be derived — Monnify deposits remain
  Route-B-only. Nothing is fabricated.
- **Reversal detector (D6):** exact-status-on-verified-record only.
  Neither provider's incoming-reversal webhook catalogue is verified in
  sandbox (B1/B2); periodic re-verification of already-eligible deposits
  is **not** wired (classify job runs at record time) — a reversal
  arriving later is caught only when a future detector pass runs
  (10C.5/offline tooling). Unverified webhook evidence creates incidents
  but no debits, by design.
- **Paystack/Monnify purpose evidence:** still none (Tier-A disabled in
  10C.3 stands); auto-classification remains off for both providers.

## Remaining risks / gaps for 10C.5 & 10D

1. **Activation reconciliation is a report, not yet a scheduled job or
   admin endpoint** — drift detection exists as a service method;
   operational scheduling/alerting on it is next.
2. **Provenance-vs-wallet interim divergence** between record-time
   provenance credit and process-job wallet credit (dead-lettered
   process jobs) is detectable via activation report but not yet
   auto-repaired (intentionally — never silently adjusted).
3. **Historical deposits** consumed by pre-provenance legacy splits have
   `consumed_kobo=0`; entry-derived availability + execution-exists
   guards keep them unconfirmable/unallocatable, but a one-time
   activation audit over real backfilled data is still owed at deploy.
4. **Reversal detector coverage** for later-arriving reversals needs a
   periodic verified re-check pass (designed, not wired).
5. **Manual selection API** for deposit/profile is implemented
   end-to-end (service + handler + OpenAPI); Postman counterparts are a
   docs follow-up, not a functional gap.

**Stopping after Phase 10C.4 for owner approval before Phase 10C.5.**
V1/V2 remain release blockers until Phase 10D acceptance. Failover
disabled, MFA enabled, B1–B15 preserved.
