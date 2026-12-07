# Phase 10 Acceptance Report — Protected Salary Identification

Date: 2026-12-07. Consolidates Phase 10A (audit), 10B (design), 10C.1–10C.5
(implementation), 10D (regression audit) and 10D.1 (targeted acceptance
closure). This is the formal acceptance record for the V1/V2 release
blockers. Owner decision recorded in Phase 10E: **engineering closure of V1
and V2 is approved** (2026-12-07).

Evidence classes are kept distinct throughout: mock/fake automated tests,
actual sandbox results, and outstanding external acceptance. No external
provider call was made in Phase 10D/10D.1/10E.

## 1. Acceptance statement

| Item | Status |
|---|---|
| V1 — indiscriminate automatic distribution of non-salary credits | **CLOSED (engineering), owner-approved** |
| V2 — provenance-blind scheduled distribution | **CLOSED (engineering), owner-approved** |
| Phase 10A audit | Accepted as the problem record |
| Phase 10B design | Accepted as the implementation basis |
| Phase 10C.1–10C.5 implementation | Accepted (each stage reported and reviewed) |
| Phase 10D regression audit | Conditionally accepted; defects D-1…D-5 fixed |
| Phase 10D.1 targeted closure | Accepted; defects D1-1/D1-2 fixed |
| B1–B15 external blockers | **Unchanged, still open** |
| B16–B17 new release blockers | **Open** (final prepublication remediation gate) |

## 2. Phase-by-phase evidence

| Phase | Scope | Primary artifacts | Outcome |
|---|---|---|---|
| 10A | Protected salary identification audit (no code changes) | `SALARY_IDENTIFICATION_AUDIT.md` | V1/V2 confirmed by harness measurement and code trace; S1–S4 suspected risks recorded |
| 10B | Design | `SALARY_IDENTIFICATION_DESIGN.md` (918 lines) | Deposit classification, provenance buckets, gating, reversal/deficit, scheduler, manual selection, migration/backfill, decisions D1–D9 |
| 10C.1 | Database + provenance foundation | `PHASE_10C1_IMPLEMENTATION_REPORT.md`, migration 00013 | Additive schema + primitives; no live wiring |
| 10C.2 | Identification engine + evidence capture | `PHASE_10C2_IMPLEMENTATION_REPORT.md` | Evidence snapshots, versioned HMAC fingerprints, Route-B confirmation, per-deposit availability bugfix |
| 10C.3 | Automatic distribution protection | `PHASE_10C3_IMPLEMENTATION_REPORT.md` | Tier-A auto-classification **disabled** after evidence audit; provenance gates on automatic/scheduled/manual paths; atomic consumption |
| 10C.4 | Financial lifecycle integration | `PHASE_10C4_IMPLEMENTATION_REPORT.md` | Reversal detection/compensation, deficit generation and cover, manual selection, restore-on-failure/retry, activation report |
| 10C.5 | API + operational integration | `PHASE_10C5_IMPLEMENTATION_REPORT.md`, migration 00014 | Versioned sender keys, durable suspension flag, drift gate, periodic reversal pass, deduplicated notifications, admin visibility, ops alert |
| 10D | Comprehensive regression audit | `PHASE_10D_REGRESSION_REPORT.md` | V1/V2 reproduction verified closed; K7 root-caused/fixed; D-1…D-5 fixed |
| 10D.1 | Targeted acceptance closure | `PHASE_10D1_CLOSURE_REPORT.md`, migration 00015 | DB-coordinated global suspension; durable fair reversal progress; full-externalised reversal accounting; D1-1/D1-2 fixed; full race suite PASS |

## 3. V1/V2 root causes (from the 10A audit)

**V1 — indiscriminate automatic distribution.** The code's definition of a
"salary deposit" was purely attributional: a provider-verified credit with
`dedicated_nuban` channel whose receiver matched a PaySplit collection
account. Every such deposit was credited and immediately split under the
user's rules. There was no salary-cycle entity, expected amount, payday
window, employer allowlist, or sender-purpose check anywhere. Measured
consequence: a friend's ₦500,000 with misleading narration moved ₦50,000 to
savings and paid a ₦100,000 beneficiary exactly like the employer's later
₦500,000, and the rules then applied again to the real salary.

**V2 — provenance-blind scheduling.** `run_schedule` executed against the
whole collection balance (or a configured amount) without regard to where
the funds came from. Any credited-but-unsplit money could be consumed by a
due schedule, including funds the owner had not confirmed as salary.

The audit also recorded suspected risks that were **not** assumed as facts:
S1 sender-name reliability, S2 narration forgeability, S3 amount/timing
heuristics, S4 Monnify sender-evidence availability. None was used to
justify eligibility.

## 4. Remediation architecture (implemented)

- **Deposit classification** on `salary_deposits`: `pending_evidence`,
  `awaiting_confirmation`, `salary_eligible`, `non_salary_confirmed`,
  `held_reversed`. New deposits start `pending_evidence`.
- **Provenance accounting**: `user_provenance_balances` counters and an
  append-only `provenance_entries` signed-delta ledger with buckets
  `identified`, `unconfirmed`, `deficit`. Every collection-wallet movement
  has a provenance counterpart recorded in the same transaction.
- **Owner confirmation is mandatory**: `POST /v1/salary-deposits/{id}/confirm-salary`
  (or `confirm-non-salary`). Tier ≥ 2 required; ownership-scoped (foreign →
  404). Confirmation allocates the deposit's provably available amount and
  optionally creates a payroll source; it never initiates payouts itself.
- **Payroll sources** (`/v1/payroll-sources`): owner-registered records keyed
  by a versioned HMAC sender fingerprint, bank, display name, narration
  pattern and optional amount range. They group/display and scope schedules;
  they do **not** auto-classify deposits in the current integration.
- **Scheduler protection**: scheduled runs spend identified, unconsumed,
  undeficit provenance only (profile-scoped when the schedule names a
  source); shortfall skips and notifies unless
  `allow_partial_distribution` is explicitly set. Unconfirmed funds are
  never supplemented.
- **Manual selection**: `POST /v1/splits/execute` accepts optional
  `salary_deposit_id` / `payroll_source_id`; the general manual path consumes
  unconfirmed first, then identified, and always enforces bucket
  sufficiency under lock.
- **Payout recovery**: terminal payout failure restores provenance to the
  original deposit/bucket/profile; retry re-consumes exactly the restored
  amount; ambiguous outcomes stay consumed/reserved until terminal.
- **Reversal deficits**: a verified provider reversal posts a compensating
  ledger entry capped at available balance and debits provenance; any
  already-externalised portion becomes a visible `deficit` that suspends
  automatic distribution until an explicitly confirmed deposit covers it.
  Duplicate reversals are no-ops. Unverified reversal-like evidence creates
  an incident and debits nothing.
- **Global suspension**: per-instance `AUTO_DISTRIBUTION_SUSPENDED` **and** a
  durable `system_controls` row (migration 00015) toggled through
  `PUT /v1/admin/salary-identification/suspension`. DB read errors fail
  closed. Crediting and manual owner execution continue; automatic and
  scheduled distribution hold/skip.
- **Reconciliation**: activation report (counters vs entries vs wallet
  coverage), admin status/health surfaces, periodic verified reversal
  verification with durable fair-rotation progress, and a
  `provenance_drift` critical ops alert.
- **Notification controls**: durable outbox with dedupe keys for held,
  confirmed, reversed, schedule-skip and deficit-recovery messages.

## 5. Provider evidence limit (why owner confirmation remains mandatory)

Paystack and Monnify, as integrated, do **not** provide authenticated
payroll-purpose evidence:

- Paystack narration is sender-typed free text relayed by the provider;
  sender name/bank/account are attested *identity* facts, not purpose.
- Monnify `paymentDescription` is the same class of free text, and no
  sender-account field is mapped (S4) so no fingerprint can be derived.

Phase 10C.3 therefore **disabled Tier-A automatic classification for both
providers**. Confirmation-triggered distribution is owner-authorized
routing, not fully autonomous salary identification, and is described that
way everywhere. Mock narration fixtures exist only inside tests.

## 6. Financial invariants (verified)

1. Provenance counters equal entry sums per bucket; per-deposit
   `consumed_kobo` equals consumption−restore entries (`ReconcileProvenance`).
2. No negative bucket; identified spendable is deficit-gated under lock.
3. Every automatic/scheduled/manual split consumes exactly the moved amount
   in the same transaction as the split and payout reservation.
4. Reversal accounting: `reversed = wallet debit + deficit`, with the
   externalised portion never assumed recoverable and never silently
   re-counted.
5. Duplicate credits, splits, restores, retries and reversals settle once.
6. Unconfirmed funds are never consumed by automatic or scheduled paths.
7. Ledger remains balanced after every scenario (`requireLedgerBalanced`).

## 7. Regression evidence

- **Phase 10D:** friend/employer scenario re-run; all collection-wallet
  mutation sites traced to provenance; failure/ambiguity/retry/reversal
  lifecycles verified; K7 root-caused to fixed-window boundary timing and
  fixed with an injectable clock preserving the exact assertion; migration
  00012→00014 with seeded history preserved balances and payout history.
- **Phase 10D.1:** multi-instance DB-coordinated suspension (config
  disagreement, concurrent workers, scheduler, DB coordination failure,
  fresh instance), submitted-payout reconcilability under suspension,
  >50-deposit fair reversal progress with outage/rotation/restart,
  full/partial/duplicate/pre/post-distribution reversal accounting and a
  fully externalised reversal (0 wallet debit, 50M deficit), V1/V2 scenario
  re-run, full `go test -race ./...` PASS with zero data races.

## 8. Blocker register after Phase 10

| Range | State |
|---|---|
| B1–B15 | Unchanged and open (external/provider/owner gates; see `KNOWN_ISSUES_AND_BLOCKERS.md`) |
| V1 | **Closed (engineering), owner-approved** |
| V2 | **Closed (engineering), owner-approved** |
| B16 | **Open** — vulnerable default Go toolchain (use a patched, verified toolchain everywhere) |
| B17 | **Open** — cross-version payroll-source duplication (transactional uniqueness + concurrency tests before deployment) |
| K8/race-mode limitation | Retained as a documented testing limitation; no root cause claimed |

## 9. What is verified where

- **Verified locally (mock/fake providers, isolated PostgreSQL):** all
  classification, provenance, gating, reversal, suspension, concurrency,
  crash-recovery and accounting behaviour above; the full suite and race
  suite.
- **Verified in actual sandbox:** Bytid KYC journey; Monnify auth/banks/
  balance reads and one reserved account (Phase 5/6 evidence, unchanged by
  Phase 10).
- **Outstanding external acceptance:** simulated ₦1,000 salary deposit
  (Monnify simulator HTTP 403), live deposit webhooks (no public URL),
  Monnify disbursement + MFA, real failover/failback, NIN-only sign-off,
  Brevo delivery, real `pg_dump` drill, GitHub Actions execution,
  publication, deployment, demo recording.

## 10. Conclusion

V1 and V2 are remediated, independently regression-audited, and closed at
the engineering level with owner approval. The remaining blockers are
external/provider/owner gates plus the two newly registered release
blockers B16/B17, which belong to the final prepublication remediation
gate. No unresolved requirement in this report is declared passed.
