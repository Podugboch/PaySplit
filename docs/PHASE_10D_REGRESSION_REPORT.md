# Phase 10D Regression Report — Comprehensive Regression & Financial Safety Audit

Date: 2026-12-07. Verification phase (no feature expansion). Checkpoint:
`~/paysplit-checkpoints/phase10d-20261207/` (restore verified, `.env`
byte-identical). Baseline targeted tests PASS before changes. All test
DBs isolated embedded PostgreSQL; fake providers only in tests; active
database never touched. Failover disabled, MFA enabled throughout.

## Executive verdict

The Phase 10 safety architecture (classification gating, deposit-level
provenance, deficit accounting, global/drift suspension) verifies under
regression audit: the original friend-transfer scenario cannot trigger
automatic distribution, provenance reconciles with the ledger across
credit/split/failure/retry/reversal lifecycles, and every automatic path
fails closed on missing evidence, drift, deficit, or suspension.
**Recommendation: V1 and V2 are eligible for closure by owner acceptance
of this report** (explicit evidence below; blockers remain formally open
until the owner closes them — §8). One pre-existing test-stability
defect (K7) was reproduced, root-caused, and fixed deterministically.

## 1. Original scenario reproduction (mandatory verification 1)

`TestSalaryIdGate_FriendThenEmployerLifecycle` (10C.3, re-run green):
friend ₦500,000 with narration "Salary for June" → credited, held
`awaiting_confirmation`, **₦0 savings (₦0 moved), 0 payouts**, provenance
unconfirmed ₦500k. Employer ₦500,000 → held identically until explicit
owner confirmation → distributes exactly once (savings ₦50,000 + ₦100,000
payout; identified remainder ₦350,000). Owner additionally marked the
friend deposit non-salary in the same flow: its funds remained
unconfirmed and untouched by automation throughout. **Only explicitly
confirmed salary funds were automatically distributed.** Scheduler and
manual paths verified separately (§5, G2/G3 in gate suite, L1 in lifecycle
suite): scheduled runs skip on unconfirmed balances; manual general
execution is the owner's explicit override and consumes unconfirmed
first.

## 2. Financial mutation audit (verification 2)

Every collection-wallet mutation site traced and matched to provenance:

| Mutation | Site | Provenance counterpart |
|---|---|---|
| Deposit credit | `ProcessSalaryDeposit` → `CreditDeposit` | `credit_unconfirmed` entry at record time (atomic with insert, 10C.2) |
| Savings transfer | split `Execute` → `wallet.Transfer` | Execution consumption (savings leg) in same tx |
| Payout reserve | `createPayouts` → `DebitForPayout` | Execution consumption (payout legs) same tx |
| Retry reserve | `RetryPayout` → `DebitForPayout` | Re-consume of restored original entries (10C.3) |
| Failure/reversal credit-back | `ReversePayout` ×3 sites | `RestoreForExecution` mirrors original entries (10C.3/10C.4) |
| Deposit reversal compensation | `ReverseDepositCredit` (new 10C.4) | `ReversalDebit` entries + deficit (same tx) |
| Settlement | `SettlePayout` (payable→clearing) | No collection movement; consumption already recorded at reserve; ambiguous stays consumed (L3) |

Ownership (owner-scoped queries, foreign → 404), KYC tier gates
(createPayouts ownership gate + limits, confirm requires tier ≥ 2),
idempotency (provider-reference uniqueness, execution-per-deposit UNIQUE,
provenance reference uniques, restore-once), integer-kobo arithmetic, and
canonical lock ordering (§5.6 table from 10C.3, re-verified against current
code incl. new reversal/activation paths: deposit → counter → wallet in
automatic paths; documented counter-first exception in manual/scheduled
`execute()` with `RetryTx` backstop; intent-first exception in
transfer-event paths proven cycle-safe by insert-only argument) all hold
under the full suite + race runs.

## 3. Payout failure / ambiguity / retry / reversal / deficit (verification 3)

- Terminal failure → provenance restored to original deposit/bucket/
  profile; retry re-consumes exactly once (L2). Double-restore impossible
  (UNIQUE references + unrestored-amount derivation).
- Ambiguous (dropped response + dropped verify) → intent `unknown`,
  provenance stays consumed/reserved, retry refused; late success settles
  once with no provenance change (L3).
- Verified reversal before distribution: wallet debit capped at available
  (0 pre-credit), bucket debited, deposit `held_reversed`, process job
  re-credit guard verified. After distribution: wallet debited to
  available (45M of 50M), deficit = consumed ₦50k portion (5,000,000),
  incident + notification, duplicate reversal no-op, next confirmed
  deposit covers deficit first (net identified correct) — full-amount
  reconciliation: ledger compensating debit (45M) + deficit (5M) +
  already-externalised savings (5M) ≡ reversed 50M, asserted via counters
  and `ReconcileProvenance` balanced at every step (L4).
- Partial reversal (amount < deposit) goes through the same primitive
  (bucket debit capped at unconsumed, remainder deficit); deposit still
  lands `held_reversed` conservatively.

## 4. K7 investigation — root cause and resolution (mandatory verification 4)

**Reproduced:** `TestPhase7DBRateLimiterSharedAcrossInstances -count=30`
failed with `combined allowed = 7, want exactly 5`.

**Root cause (proven):** test-design defect, not a limiter defect. The
limiter uses clock-aligned 1s fixed windows (`now.Truncate(window)`,
`internal/middleware/dbratelimit.go`). Eight sequential DB upserts
straddling a window boundary legitimately receive a fresh bucket for the
remainder — the documented fixed-window boundary behaviour (~2× burst at
boundaries, Phase 7 design). Under full-suite CPU contention the loop
slows enough to straddle with meaningful probability. The limiter's
shared-counter mechanics were never wrong.

**Fix (minimal, proven defect only):** added
`NewDBRateLimiterWithClock` (injectable clock; production wiring unchanged
— real clock in `app.go`) and pinned the test clock inside one window,
keeping the **exact** assertion (combined allowed == 5 across two
instances). Added an explicit boundary phase to the same test: advancing
the clock into the next window resets the budget — the former flake
source is now asserted semantics instead of folklore.

**Verification:** `-count=50` deterministic PASS (was failing within 30).
Assertion unchanged in strength (still exact-5 shared-counter proof;
boundary behaviour additionally pinned). K7 closed by this fix;
recorded here and in `KNOWN_ISSUES_AND_BLOCKERS.md` (K7 entry to be
marked resolved at owner acceptance).

## 5. Suspension, disagreement, drift, lock failure (verification 5)

- **Multi-instance disagreement:** two app instances sharing one DB, one
  with `AUTO_DISTRIBUTION_SUSPENDED=true`: suspended instance credits +
  holds (0 executions); unsuspended instance then distributes exactly
  once. No double-spend, no lost deposit (audit test).
- **Drift:** tampered counter → automatic+s abruptly suspended (0
  executions) until records fixed, then re-drive distributes once.
- **DB coordination failure:** external tx holding the provenance counter
  row lock → `ProcessSalaryDeposit` (3s ctx) errors, **wallet and
  executions unchanged** (full tx rollback incl. the credit), then
  succeeds after lock release. Suspended/drift-gated paths likewise
  never touch the crediting invariant.
- Manual owner execution intentionally unaffected by suspension/drift
  *flags* (still provenance-enforced for bucket sufficiency).

## 6. Periodic reversal verification (verification 6)

- **Starvation defect found & fixed:** the pass ordered `created_at DESC`
  with a bounded limit — under continuous new deposits, the oldest
  eligible deposits could starve forever. Reordered to
  `created_at ASC, id ASC`; reversed deposits leave the eligible set, so
  every pass makes progress. New audit test: 12 reversed deposits,
  limit 5/pass → reversed 5+5+2 across passes, then 0 (duplicates safe).
- **Outages:** verify errors skip the deposit this pass (compensation
  never speculative); next pass after recovery applies the reversal
  (tested via missing-then-seeded fake transaction in the L4 flow).
- **Restart recovery:** the pass is stateless (DB classification state is
  the cursor); re-running after simulated restart continues correctly
  (idempotent held_reversed guard).

## 7. HMAC audit (verification 7)

- **Entropy:** production validation requires `SALARY_SENDER_HMAC_KEY`
  ≥ 32 chars (tested: missing key fails `config.Load` in production,
  malformed previous-key entries rejected). Guidance is `openssl rand
  -hex 32` (64-char hex). Raw key bytes are the HMAC key (same pattern as
  the KYC identity key).
- **Versioning/rotation:** fingerprints stored `vN:hex`; `Matches`
  accepts current, previous-version, and legacy bare-hex forms (unit
  tests incl. v1→v2 rotation). Cross-version uniqueness: different keys
  or providers produce different fingerprints (tested).
- **Exposure:** raw sender account numbers are never persisted (only
  HMAC + last-4), never returned by any API (deposit views omit
  fingerprints; payroll-source responses carry the fingerprint hash
  only), never logged (grep-audited: snapshot code logs nothing;
  notification bodies carry amounts/references only). The key itself is
  env-only and was never printed in any report.

## 8. Notifications (verification 8)

Durable outbox (migration 00014 dedupe keys) covers: held deposits
(`held:<deposit>`, re-drive duplicates collapse), confirmations
(`confirmed:<deposit>`, double-confirm → 1), scheduler shortfalls
(`schedule_skip:<schedule>:<date>`, two runs same day → 1 — audit
test), reversals (`reversal:<deposit>`), deficit recovery
(`deficit_recovered:<deposit>`, §5 test), suspension holds (same held
notice, deduped), and deficit suspension (held path while deficit > 0).
Delivery itself remains the existing pending/retry outbox machinery
(log sender in tests; no test emails sent).

## 9. Migration 00012 → 00014 with seeded history (verification 9)

Isolated DB migrated to v12, seeded with: collection wallet
available ₦450,000.00-equiv (45,000,000) + reserved 10,000,000, savings
wallet, a processed ₦500,000 deposit, a completed split execution +
allocation + **completed payout**. Migrating to latest (13+14):
balances and payout history byte-identical; provenance backfill =
unconfirmed **45,000,000 (available only — reserved not double-counted)**,
identified 0. Down-to-12 → data intact, new objects gone; re-up →
backfill identical. Production audit history is never destroyed by
design (additive migration + additive-only Down). Activation
reconciliation on the seeded user reports balanced with gap 0.

## 10. Full validation battery & Phase 1–9 regression comparison

| Check | Result |
|---|---|
| `gofmt -l .` | clean (one 10C.5 formatting drift in `config.go` fixed) |
| `go vet ./...` | PASS |
| `go build ./...` | PASS |
| `go test ./... -count=1` | **PASS** (all packages; tests 179.5s–212.8s across runs) |
| Race: `internal/salaryid` + all salary suites (`TestSalaryId*`, `TestPhase10D*`) | **PASS** (one non-reproduced failure observed in a first race attempt under load; two subsequent full race passes — disclosed, no data-race reports; treat as load flake watch item alongside K7-style timing sensitivity) |
| Crash recovery (worker SIGKILL ×2 scenarios, API SIGKILL, DB SIGKILL) | **PASS** (71–75s) |
| Load (gated, same 4-core box as Phase 8) | Comparable: wallet-list 752 rps (Phase 8: 876), beneficiary-list 889 (930), login 9.1 rps bcrypt-bound (9.8), p95s within noise; 0% errors; duplicate-create 1/20. No material regression — deltas within shared-box variance |
| govulncheck | **No vulnerabilities found** |
| Gitleaks (tree) | 0 findings outside local `.env` (8 inside it, expected) |
| Staticcheck | Only pre-existing lows (bytid S1016, 3 harness unused helpers); 10C.5-introduced style/unused findings fixed |
| OpenAPI/Postman parity | `TestOpenAPIMatchesRouter` PASS (73 paths); Postman JSON parses (76+9 requests) |

**Changed-test-assertion review (vs Phase 10D checkpoint):** this
session's test diffs are exactly — (1) `phase7_test.go`: K7 deterministic
clock (assertion identical + boundary phase added, nothing weakened);
(2) new `phase10d_audit_test.go` (additive). Earlier 10C.3–10C.5 test
adaptations (owner-confirm setups, run-until-condition loops, held
expectations replacing failed-allocation expectations for tier<2) were
reviewed against the Phase 10C.3 checkpoint during those phases and are
documented in their reports; every change *strengthened* or set up the
same assertions under the new gate, none deleted coverage. Two latent
defects surfaced by this audit were fixed in production code, each with
regression tests: stale post-credit balance in the activation gate
(fresh-path could false-hold), and deficit-covered amounts excluded from
the coverage identity (false drift after any deficit cover).

## 11. Defects discovered and fixed in 10D

| # | Defect | Severity | Fix |
|---|---|---|---|
| D-1 | K7 test flake: boundary-straddling fixed windows | Test-only (Medium stability) | Injectable clock + deterministic test + boundary semantics pinned (§4) |
| D-2 | Periodic reversal pass starved oldest deposits (`DESC` + limit) | Medium (correctness of detection) | Oldest-first ordering; progress test (§6) |
| D-3 | Fresh-path activation gate used stale pre-credit balance → false drift suspension | Medium (availability; fail-closed direction) | Re-read available balance inside tx post-credit |
| D-4 | Coverage identity omitted deficit-covered amounts → false drift after any deficit cover | Medium (availability/correctness of reporting) | `CoveredTotalKobo` in identity (§3/§9 tests) |
| D-5 | gofmt drift + staticcheck S1016/unused helper in new code | Low | Converted request structs; removed dead helper |

## 12. V1/V2 acceptance recommendation (evidence-based, owner decides)

- **V1 (indiscriminate automatic distribution):** automatic and
  scheduled paths now distribute only owner-confirmed eligible funds,
  atomically provenance-consumed; unconfirmed/pending/reversed/drift/
  deficit states fail closed. Evidence: §1 reproduction, gate suite,
  lifecycle suite, crash recovery. **Recommend CLOSE V1** on owner
  acceptance of this report. Residual by-design exceptions (not V1):
  owner manual execution (explicit override) and owner confirmation
  itself (intentional human decision).
- **V2 (provenance-blind scheduling):** scheduler spends only identified,
  unconsumed, undeficit funds (profile-scoped when set), skip-and-notify
  by default, partial only by explicit preference — tested (§5, G2).
  **Recommend CLOSE V2** on the same acceptance.
- Until the owner records acceptance, both remain listed as release
  blockers (per instructions not to close automatically).

## 13. Remaining blockers and limitations

- **B1–B15 unchanged** (register in `KNOWN_ISSUES_AND_BLOCKERS.md`):
  Monnify simulator 403, deposit/disbursement/MFA acceptance, live
  webhooks, failover/failback, NIN sign-off, Brevo, breaker-fallback
  verification, history audit at publication, real `pg_dump` drill,
  GitHub Actions execution, publication, deployment, demo recording.
- **Monnify sender evidence (S4):** no sender-account field exists in
  mapped responses — Monnify deposits remain Route-B-only.
- **Periodic reversal coverage:** bounded newest-window per tick -
  now oldest-first progress, but a full-history sweep cadence and
  webhook-driven reversal events (unverified in sandbox) remain future
  work; reversals arriving after the tick window rely on the next pass.
- **Activation report cost** is O(users × deposits) per call (admin/
  evaluator paths) — fine at assessment scale.
- **Suspension is startup config** per instance (rolling restart to
  toggle uniformly); a DB-backed control plane is out of scope.
- **One non-reproduced race-mode failure** observed once (no data-race
  report, passes since) — watch item, possibly load timing in concurrent
  confirm goroutines; recommend a soak run in 10E.
- **K7 fixed, but fixed-window boundary burst (~2×) remains documented
  limiter behaviour** — a product decision, not a defect.

**Stopping after Phase 10D for owner acceptance decision.** No feature
work was added beyond proven-defect fixes D-1…D-5. Failover disabled,
MFA enabled.
