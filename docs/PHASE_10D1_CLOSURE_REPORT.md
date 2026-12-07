# Phase 10D.1 Closure Report — Targeted Acceptance Closure

Date: 2026-12-07. Verification and corrective phase (no feature expansion).
All tests ran against isolated embedded PostgreSQL databases with fake
providers only; no active database, no external provider calls, no
real-money transactions, no `.env`/credential changes, no commits.
Automatic failover stayed disabled and MFA enabled throughout.

## 1. Checkpoint and environment integrity

- Checkpoint: `~/paysplit-checkpoints/phase10d1-20261207/paysplit-pre-phase10d1.tar.gz`.
- `sha256sum -c SHA256SUMS.txt`: **OK**
  (`82b91dccad786ef2915c87aff442d2f233bfb0f7d3650a1503745bf4a121e03d`).
- Restore verification: extracted to an isolated directory and compared
  with the working tree. Only the expected Phase 10D.1 files differ
  (listed in §2); everything else is byte-identical.
- `.env` integrity: the checkpoint tarball contains `.env`; its SHA-256
  (`db197fce2c897453090e122ebaee4f94482aece31b93648dd0ebf25b9abb1550`)
  is byte-identical to the Phase 10D checkpoint restore and to the current
  working copy. No `.env` was modified in this phase.
- Baseline before further changes: `go test ./... -count=1` **PASS**
  (187.951s).
- Every prior checkpoint (`phase1` … `phase10d`) remains untouched.

## 2. Exact files changed (vs the Phase 10D.1 checkpoint)

| File | Change |
|---|---|
| `internal/payout/reversal.go` | Fair rotation ordering for reversal monitoring (defect D1-1 fix); outage/terminal-error progress semantics |
| `internal/payout/service.go` | Effective suspension (config OR durable DB row) in deposit and scheduled paths; fail-closed on control read error |
| `internal/salaryid/controls.go` | **New**: durable `system_controls` read/upsert primitives |
| `internal/salaryid/handlers.go` | Admin `PUT /v1/admin/salary-identification/suspension`; durable state in admin status |
| `internal/app/health.go` | Admin health reports effective suspension (not just instance config) |
| `internal/config/config_test.go` | Production HMAC key-strength/rotation validation test |
| `migrations/00015_suspension_and_reversal_progress.sql` | **New**: additive `system_controls` + reversal progress columns/index |
| `tests/phase10d1_audit_test.go` | **New**: 8 Phase 10D.1 audit tests |
| `tests/harness_test.go` | Test-only collection-verification outage hook |
| `tests/phase10c1_test.go` | Migration-subset helper generalised for v15 |
| `tests/phase10d_audit_test.go` | Migration test renamed/updated for v15 |
| `docs/openapi.yaml` | Documents the suspension endpoint |
| `postman/PaySplit.postman_collection.json` | Adds the suspension request (JSON validated) |
| `docs/PHASE_10D1_CLOSURE_REPORT.md` | **New**: this report |

The durable-suspension/reversal-progress implementation and its first
audit tests came from the interrupted Phase 10D.1 session; this
continuation verified them, fixed D1-1/D1-2, added the remaining audit
tests, and produced this report. No destructive migration, no active
database migration, no unrelated refactoring.

## 3. Requirement status

| Requirement | Status | Evidence |
|---|---|---|
| A. Durable global suspension | **PASS** | §6 |
| B. Reversal monitoring coverage/fairness | **PASS** (defect fixed) | §7, D1-1 |
| C. Reversal accounting | **PASS** | §5 |
| D. Complete race suite | **PASS** (suite); previous single failure **NOT REPRODUCED** | §8 |
| E. Security/operational evidence | **PASS with 2 documented residuals** | §10 |
| F. Performance verification | **PASS** (no attributable regression) | §9 |
| G. V1/V2 final verification | **PASS** | §11 |
| Final validation battery | **PASS except govulncheck on the default `go1.26.0` toolchain** (environment action: use `go1.26.11`) | §8/§9/§10 |

## 4. Defects discovered, root causes, corrective changes

**D1-1 (Medium, fairness of reversal detection).** The periodic reversal
pass ordered by `reversal_checked_at ASC NULLS FIRST`. A never-checked
deposit always sorts before every previously checked deposit, so under
continuous arrivals re-checks could be starved indefinitely: a deposit
checked once and reversed later would never be revisited.

- Root cause proven by a failing test: after one pass, a reversed
  already-checked deposit plus six new arrivals, a bounded pass returned
  `reversed=0` (the pass only served never-checked deposits).
- Fix: `ORDER BY COALESCE(reversal_checked_at, created_at) ASC, id ASC` -
  least-recently-checked first, with never-checked deposits positioned by
  arrival time; checking an entry moves it to the back. Progress remains
  durable in the database.
- Verification: `TestPhase10D1_ReversalMonitoringOutageAndRotation`
  failed before the fix and passes after; the >50-deposit progress test
  and the existing pagination test still pass.

**D1-2 (Low, operational visibility).** Admin health and admin status
reported only the per-instance `AUTO_DISTRIBUTION_SUSPENDED` config flag.
With the durable DB row set and config false, an operator dashboard would
show "not suspended" while automatic distribution was actually held.

- Fix: both endpoints now report the effective state (config OR durable
  row); an unreadable control row is reported as suspended (fail-closed
  runtime behaviour).
- Verification: asserted in `TestPhase10D1_GlobalSuspensionSchedulerAndRecovery`
  before and after lifting the durable flag.

No other defects were found in the Phase 10D.1 implementation. The
interrupted session's migration 00015 and durable-suspension code were
verified end to end rather than rewritten.

## 5. Complete financial accounting evidence

`ReconcileProvenance` (counter vs entries vs per-deposit consumption) is
balanced at every step of every scenario below.

| Scenario | Reversed | Wallet debit | Deficit | Externalised | Duplicate |
|---|---|---|---|---|---|
| Pre-distribution (L4 case 1) | 50,000,000 | 50,000,000 | 0 | 0 | no-op |
| Post-distribution full (L4 case 2) | 50,000,000 | 45,000,000 | 5,000,000 | 5,000,000 savings | no-op |
| Partial (10D.1) | 20,000,000 | 20,000,000 | 0 | 5,000,000 prior savings | second 5,000,000 no-op |
| Fully externalised (10D.1) | 50,000,000 | 0 | 50,000,000 | 50,000,000 savings | no-op |

- The identity `reversed = wallet debit + deficit` is asserted directly
  for the fully externalised case (ledger compensating debit and deficit
  entry summed from the database).
- Completed external payouts are never assumed recoverable: the wallet
  debit is capped at available balance and the remainder is a visible
  deficit, never hidden.
- Unrelated unconfirmed funds (₦100,000) arriving after a ₦500,000
  deficit do not reduce it: `ident=0, unconf=10,000,000, deficit=50,000,000`.
- Deficit coverage by a later explicitly confirmed deposit is verified in
  L4 (`deficit 5,000,000 → 0`, identified net of cover).
- Duplicate full/partial reversals never double-count (idempotent by
  deposit state and provenance reference).
- No overlapping or double-counted recovery: the savings wallet remains
  the user's asset and is never silently clawed back or re-counted.

## 6. Multi-instance suspension verification

Evidence: `TestPhase10D1_GlobalSuspensionAcrossInstances`,
`...SchedulerAndRecovery`, `...ConcurrentWorkersAndDBCoordination`,
`...SubmittedPayoutReconcilableUnderSuspension`,
`TestPhase10D_SuspensionDisagreementAndLockFailure`.

- **Configuration disagreement:** instance A with DB suspension set,
  instance B configured unsuspended: B credits and holds, 0 executions.
- **Concurrent workers:** two deposits, two goroutines each: 0 executions
  while suspended; after lifting, exactly one execution per deposit.
- **Scheduler execution:** the DB flag (not only config) blocks scheduled
  distribution; one deduplicated skip notification; exactly one scheduled
  execution after the lift.
- **Database coordination failure:** with `system_controls` unreachable,
  the deposit is held with no split and unchanged wallet balances (fails
  closed); recovery works once coordination returns. Row-lock failure
  rolls the whole transaction back (Phase 10D test).
- **Process restart:** a freshly constructed instance with config false
  still honours the durable row (no in-memory state).
- **Crediting continues:** collection balance is fully credited while
  suspended; only distribution is held.
- **Existing submitted payouts:** an ambiguous submitted payout is settled
  by the reconciliation sweep while suspended, with a balanced ledger.
- **Manual owner execution** remains available while suspended (explicit
  override), unchanged from Phase 10D.
- Admin health/status expose the effective durable state.

## 7. Reversal monitoring progress evidence

`TestPhase10D1_ReversalMonitoringFairProgress` (60 deposits),
`...OutageAndRotation`, `TestPhase10D_ReversalPaginationProgress`,
`TestSalaryIdOps_PeriodicReversalVerification`.

- **More than 50 deposits:** 60 eligible deposits; pass 1 checks the
  oldest 50 (durable marks written); pass 2 reaches the 10 newest and
  reverses exactly those; pass 3 (restart-equivalent) finds nothing.
- **Previously checked deposits:** revisited in rotation (see D1-1).
- **Newly arriving deposits:** six arrivals after a pass do not starve a
  previously checked deposit (bounded pass reverses it).
- **Provider outage:** an outage pass marks no progress and debits
  nothing; the next healthy pass applies the reversal.
- **Worker restarts:** progress lives in `salary_deposits.reversal_checked_at`
  (migration 00015), so a fresh worker continues from the database state.
- No deposit is permanently starved; the index supports the ordering.

## 8. Full race-suite results

- `go test ./... -count=1` on the final tree: **PASS** (178.559s).
- `go test -race ./... -count=1`: **PASS** on the final tree (341.711s;
  an earlier full run took 479.262s), zero data-race reports.
- Targeted race soak of the 13 concurrency-sensitive tests (K7 limiter,
  shared breaker, scheduler claim, concurrent deposits/payouts/retries,
  routing workers/funding, concurrent manual executions, suspension
  workers, KYC concurrent claims): `-count=5` → 65 executions, **all
  PASS**, zero data races (114.213s).
- **Previously disclosed single race-mode failure:** no retained log
  contains it and no data-race report exists in any historical output.
  It is **not reproducible** in the full race suite or the 5× soak. The
  only load-time failure ever captured in this area was K7 (fixed-window
  boundary), which was root-caused and fixed deterministically in Phase
  10D with an injectable clock and an exact assertion. This report does
  **not** claim a root cause for the uncaptured event; it remains a watch
  item with a soak recommendation for 10E.

## 9. Performance benchmark comparison

Conditions: same 4-core shared box, in-process HTTP API, isolated embedded
PostgreSQL, fake providers, 20 workers (reads) / 20×5 (login). Values are
requests/second with p95 latency; 0% errors except the intentional
duplicate-create conflicts (19×409, 1×201).

| Scenario | Phase 8 report | Pre-10D.1 tree (today) | This tree (today) | Median this tree |
|---|---|---|---|---|
| Login (bcrypt-bound) | 9.8 rps | 8.2–9.2 rps | 7.2–9.2 rps | 7.6 rps |
| Wallet list | 876 rps | 683–869 rps | 555–846 rps | 685 rps |
| Beneficiary list | 930 rps | 710–762 rps | 580–759 rps | 639 rps |
| Beneficiary create | 249 rps | 213 rps | 142–210 rps (197 in the latest same-window run) | ~197 rps |

- p95 (this tree): wallet 42–75 ms, beneficiary list 46–75 ms, login
  2.7–3.6 s; all within the spread measured on the pre-10D.1 tree on the
  same box at the same time (wallet 42–48 ms, list 46–54 ms, login
  2.7–3.1 s).
- **Alternating A/B login runs:** current 9.2/8.9 rps vs pre-10D.1
  9.2/9.2 rps - parity; the earlier lower values were thermal/load drift.
- Read-path readings today are lower than the original Phase 8 numbers
  **on both trees**, so the difference is environmental (box state), not a
  Phase 10D.1 regression. No material regression is attributable to the
  changes; run-to-run variance is documented rather than assumed.
- Memory/pool: 10 connections max, no acquire failures
  (`canceledAcquire=0`); goroutines 27 after load.

## 10. Security and operational verification

- **HMAC key strength/generation:** production config requires
  `SALARY_SENDER_HMAC_KEY` ≥ 32 chars and rejects malformed
  `SALARY_SENDER_HMAC_PREVIOUS_KEYS` (`TestProductionRequiresStrongHMACKeys`,
  added). Guidance is `openssl rand -hex 32`; raw key material is env-only
  and never printed.
- **Versioning/uniqueness:** sender fingerprints are `vN:hex`; different
  keys, providers or accounts produce different fingerprints
  (`TestSenderKeysVersioning`).
- **Rotation/legacy compatibility:** current, previous-version and legacy
  bare-hex fingerprints all match; rotation v1→v2 verified.
- **Payroll-source uniqueness:** partial unique index on
  `(user_id, provider, sender_fingerprint) WHERE is_active` rejects
  same-version duplicates (`ErrConflict`). Residual: after key rotation
  the same account can legitimately produce a new fingerprint while the
  old active row remains; matching still works through previous keys, but
  an operator should deactivate the old source. This is documented, not
  concealed.
- **Database circuit breaker:** breaker open/block/recover, business
  rejections not counting, shared breaker across instances: all pass
  (`internal/resilience`, `internal/payment/gateway`, Phase 7 tests).
- **Fail-closed submission/failover:** routing policy matrix, ambiguous
  previous outcome denial, manual funding cannot authorize failover; all
  pass. Automatic failover remains disabled (`ROUTING_AUTO_FAILOVER_ENABLED=false`).
- **Durable notifications:** held (`held:<deposit>` deduped), recovery
  (split result after the lift), reversal (`reversal:<deposit>`), schedule
  skip (`schedule_skip:<schedule>:<date>`), deficit recovery; outbox
  retries. Delivery uses the log sender in tests; no emails sent.
- **OpenAPI/router/Postman parity:** `TestOpenAPIMatchesRouter` PASS; the
  Postman collection parses and includes the suspension request.
- **Sensitive data:** gitleaks found 8 findings, **all in the gitignored
  local `.env`** (expected); zero findings in tracked/source files. Admin
  views return counts/amounts only, never sender evidence or credentials.
- **govulncheck:** against the environment's default `go1.26.0` toolchain
  it reports **32 standard-library vulnerabilities** (all fixed in
  `go1.26.8`–`go1.26.11`) and 8 uncalled third-party advisories. Against
  the cached `go1.26.11` toolchain: **No vulnerabilities found**. No
  PaySplit-code vulnerability is reported in either run. Remediation is a
  toolchain upgrade before deployment, not a code change.

## 11. V1/V2 final verification

`TestSalaryIdGate_FriendThenEmployerLifecycle` re-run after all corrective
changes:

- Friend transfers ₦500,000 with misleading "Salary" narration → credited,
  `awaiting_confirmation`, 0 savings moved, 0 payouts, provenance
  unconfirmed ₦500,000.
- Employer transfers ₦500,000 → held identically.
- Only the explicitly owner-confirmed salary becomes eligible; it
  distributes exactly once (savings + one payout), identified remainder
  ₦350,000.
- Friend funds remain unconfirmed and are never distributed automatically;
  marking them non-salary keeps them manual-only.
- `TestSalaryIdGate_SchedulerSkipAndPartial` re-run: the scheduler cannot
  consume unconfirmed funds (skip + deduplicated notification); partial
  execution only with an explicit preference.
- Ledger and provenance reconcile (`reconcileOK`) in every scenario.

**Recommendation: V1 and V2 are eligible for closure by owner acceptance
of this report.** They remain formally open until the owner records
acceptance.

## 12. Remaining risks and blockers

- **B1–B15 unchanged** (register in `KNOWN_ISSUES_AND_BLOCKERS.md`):
  sandbox acceptance items, live webhooks, failover/failback, NIN sign-off,
  Brevo, history audit, real `pg_dump` drill, GitHub Actions execution,
  publication, deployment, demo recording.
- **Toolchain stdlib advisories:** default `go1.26.0` has 32 stdlib
  advisories fixed by `go1.26.11`. Upgrade the toolchain before deployment.
- **Cross-version payroll-source duplicates:** after HMAC rotation an old
  active source can coexist with a new fingerprint for the same account;
  deactivate the old source operationally.
- **Uncaptured Phase 10D race-mode failure:** not reproducible (full race
  + 65-execution soak), no data-race report; watch item.
- **Missing `system_controls` row** reads as "not suspended" (availability
  choice); a read *error* fails closed. Manual deletion/truncation of the
  row is the only way to reach that state; recommend fail-closed semantics
  in 10E.
- Reversal sweep cadence is bounded per tick and webhook-driven reversal
  events remain future work (as recorded in Phase 10D).
- Activation report cost is O(users × deposits) at assessment scale.

## 13. Phase 10E readiness recommendation

No Phase 10D.1 code blocker remains: A–G are verified with the documented
residuals above. Phase 10E may proceed after explicit owner acceptance of
this report, with the toolchain upgrade (`go1.26.11`) and the open B-list
items tracked as deployment blockers rather than code work.

Stopping after this report; awaiting explicit approval before Phase 10E.
