# Phase 10C.2 Implementation Report — Salary Identification Engine

Date: 2026-12-07. Scope: identification engine + deposit evidence
capture only, per `SALARY_IDENTIFICATION_DESIGN.md` as refined.
**Automatic-distribution and scheduler enforcement are NOT activated
(Phase 10C.3). V1/V2 remain open release blockers** — legacy
distribution still splits any attributed deposit in this stage, and
this report does not claim otherwise. Checkpoint:
`~/paysplit-checkpoints/phase10c2-20261207/` (restore verified, `.env`
byte-identical). Baseline targeted tests PASS before changes; active
database never touched; fake providers only in tests.

## Changed files

| File | Change |
|---|---|
| `internal/config/config.go` | `SalarySenderHMACKey` (+ env `SALARY_SENDER_HMAC_KEY`, production ≥32-char validation mirroring the KYC key) |
| `.env.example` | Documented the new key (empty placeholder) |
| `internal/payment/gateway/models.go` | `DepositRecord` += `SenderBank`, `SenderBankAccountNumber`, `Narration`; `NormalizedEvent` += `SenderName`, `Narration` |
| `internal/payment/paystack/adapter.go` | Populates all sender fields on verify (`toDepositRecord`) and webhook normalize |
| `internal/payment/monnify/adapter.go` | Verify maps `customer.name`→SenderName, `paymentDescription`→Narration; webhook normalize maps customerName/senderName + paymentDescription/narration when present |
| `internal/salaryid/service.go` | Service now holds DB + sender key; snapshot fingerprinting uses it; **allocation provably-available guard** (per-deposit entry-derived availability *and* counter — see bugfix note below) |
| `internal/salaryid/classify.go` | **New.** `EnrichAndClassify` (bounded enrichment + Tier-A evaluation), `ConfirmSalary`/`ConfirmNonSalary` (Route B), deposit list/get, payroll-source list/update/deactivate |
| `internal/salaryid/handlers.go` | **New.** HTTP API: payroll-sources CRUD (soft-delete), salary-deposits list/get, confirm-salary / confirm-non-salary (ownership-scoped, mapped errors) |
| `internal/salaryid/models.go` | `ErrTierInsufficient`, `ErrInsufficientEvidence`; snapshot provider field |
| `internal/payout/service.go` | `Deps.SalaryID`; `RecordDeposit[From]` gains evidence-snapshot parameter and, in the **same tx as the deposit insert**: unconfirmed provenance credit (`RecordUnconfirmedCredit`), evidence snapshot, classify-job enqueue (run_at −1s so queue ordering classifies before legacy distribution) |
| `internal/payout/repository.go` | New deposits insert with `classification_status='pending_evidence'` |
| `internal/payout/deposit_reconcile.go` | Both discovery paths pass verified-record evidence snapshots |
| `internal/webhook/service.go` | Paystack webhook struct parses sender fields; snapshot built from payload, enriched from verified record on the fallback path |
| `internal/webhook/monnify.go` | Snapshot from verified record (+ webhook fields as fallback) |
| `internal/app/app.go` | Constructs `salaryid.Service`, wires it into payout deps + App, mounts routes, registers `classify_salary_deposit` job |
| `docs/openapi.yaml` | +6 paths / 8 operations (72 paths total), 5 new schemas; parity test green |
| `postman/PaySplit.postman_collection.json` + `..._environment.json` | "Salary Identification" folder (8 requests), `payrollSourceId`/`salaryDepositId` variables |
| `tests/harness_test.go` | Additive: test sender HMAC key in `testConfig` |
| `tests/routing_test.go`, `tests/worker_resilience_test.go` | Job-count helpers now run *until* payout/job exists (classify job legitimately added one step; assertions unchanged in intent) |
| `tests/salaryid_engine_test.go` | **New.** 7 engine scenarios (below) |

## Evidence rules (as implemented)

- **Capture:** every newly recorded deposit atomically gets (a) an
  unconfirmed provenance credit entry, (b) an evidence snapshot from
  the best available source — webhook payload fields when present,
  verified-record fields on fallback/enrichment paths. Sender account
  numbers are HMAC-fingerprinted (`SALARY_SENDER_HMAC_KEY`); only
  last-4 + name/bank/narration are stored. Raw account numbers are
  never persisted, logged, or echoed (tested).
- **Tier-A auto-classification** (`EnrichAndClassify`): fetches the
  verified transaction (bounded: terminal provider errors — invalid/
  not-found — leave the deposit unconfirmed permanently-for-now;
  transient ambiguous/timeout/unavailable/rate-limited/circuit errors
  return for bounded job retry). Snapshot is recorded, then eligibility
  requires ALL of: verified record matches deposit (reference/amount/
  success), sender fingerprint present, user tier ≥ 2, an active
  owner-confirmed payroll source with matching fingerprint (+bank when
  configured), and a **non-empty purpose narration matching the source's
  registered pattern** in the *verified* record. Amount/date/name are
  never eligibility inputs.
- **Route B confirmation:** `ConfirmSalary` (tier ≥ 2) allocates the
  deposit's unconsumed, provably-available amount; optionally creates a
  payroll source from the stored snapshot fingerprint (requires
  evidence). Guards: already-distributed historical deposits
  (execution exists, never classified) → 409; unattributable historical
  deposits (no provenance credit entries) → 422 via the per-deposit
  entry-derived availability check; foreign deposits → 404. Confirmation
  **never initiates payouts** (allocation only).
- **Fail-closed everywhere:** missing evidence, provider failure,
  tier < 2, no rule match ⇒ `awaiting_confirmation` with credit intact.

**Bugfix found by 10C.2 tests (10C.1 code):** `bucketAvailable` originally
derived per-deposit availability from `amount_kobo − consumed`, letting a
historical deposit with *no* provenance credit entries appear funded by
other deposits' counter balance. It is now purely entry-derived (sum of
signed entries per bucket for that deposit); 10C.1 primitive tests still
pass unchanged.

## Transaction boundaries

| Flow | Tx shape |
|---|---|
| Deposit record (+10C.2) | One tx: insert deposit → provenance credit entry → evidence snapshot → enqueue classify (−1s) → enqueue process_salary_deposit. Any failure rolls back all — no partial credit/provenance state. Duplicate provider reference ⇒ `created=false`, zero provenance writes |
| Enrichment/classification | Provider verify **outside** tx; then one tx: snapshot → tier read → rule eval → `AllocateToIdentified` (deposit lock → counter lock) |
| Owner confirm | One handler tx: tier check → historical-execution guard → optional source create → allocate. Rollback removes the created source too |
| Distribution paths | **Unchanged in 10C.2** (legacy `ProcessSalaryDeposit`, scheduler, manual) — provenance consumption wiring is 10C.3 |

## Test results (actual, 2026-12-07)

New engine suite `TestSalaryIdEngine` (7 tests, fake providers):
friend ₦500k with misleading narration held `awaiting_confirmation`
(snapshot fingerprinted, raw number absent, provenance unconfirmed =
₦500k; legacy savings movement asserted as the documented 10C.2 gap) ·
trusted source + Tier-A narration auto-classifies `salary_eligible` ·
owner Route-B confirm creates rule, second deposit auto-classifies ·
reimbursement narration held → owner confirms non-salary; missing
evidence held · foreign confirm 404, tier-1 confirm 403, **8 concurrent
confirms all succeed with exactly-once allocation** · historical guards
(distributed → 409; unattributable → 422) · duplicate delivery credits
provenance exactly once. **All PASS**, also under `-race`.

Full verification: `go vet ./...` PASS · `go test -race ./internal/salaryid/`
PASS · `go test ./... -count=1` **PASS** (all packages; tests 150.3s —
includes the two job-count helper adaptations noted above, no assertions
weakened) · OpenAPI parity PASS (72 paths).

## Remaining provenance gaps (explicit — 10C.3 work)

1. **Distribution does not consume provenance yet.** Legacy
   `ProcessSalaryDeposit`, scheduler, and manual execution still move
   wallet money without provenance consumption/restoration entries, so
   counters diverge from wallet balances as 10C.2 runs (counter ≡
   entries still holds; counter ≢ wallet until 10C.3). V1/V2 therefore
   remain **open release blockers** — this stage must not be deployed
   as a fix.
2. **Classification-after-distribution window:** the classify job is
   ordered first by `run_at`, but crashes/lease races can still let
   legacy distribution win; engine allocation then relies on counter
   availability. Owner-confirm path is guarded (409), engine path is
   documented interim behaviour until 10C.3 gates distribution itself.
3. **Monnify sender evidence is partial:** no sender-account field is
   mapped (S4/B1-gated), so Monnify deposits cannot auto-classify
   (fingerprint absent ⇒ fail-closed awaiting; Route B still works).
4. **No held-deposit notifications yet** (`deposit_awaiting_confirmation`
   kind designed, not emitted) and no scheduler/manual provenance caps.
5. **Historical counter baseline:** backfilled unconfirmed balances
   predate provenance credits; per-deposit entry-derived availability
   (the 10C.2 bugfix) is what makes historical confirmation safe.

## Compatibility risks

- New deposits now carry `classification_status='pending_evidence'`
  (previously the 00013 default `awaiting_confirmation` for backfill) —
  additive; no existing reader depended on the column before 10C.2.
- `RecordDeposit[From]` internal signature changed (evidence param);
  all in-repo callers updated; no external contract impact.
- One extra provider verify call per deposit (classification
  enrichment) — bounded by existing breakers/retries and job attempt
  caps; terminal not-found does not retry.
- Production deployments now **require** `SALARY_SENDER_HMAC_KEY`
  (≥32 chars) — deliberate fail-fast, mirroring the KYC key; sandbox/dev
  unchanged.
- OpenAPI +6 paths, Postman +8 requests — additive; collection file
  rewritten by JSON tooling with identical structure/content otherwise.

**Stopping after Phase 10C.2 for owner approval.** Next stage (10C.3)
wires provenance consumption into automatic/scheduled/manual
distribution and activates enforcement — V1/V2 close only there.
Failover still disabled, MFA still enabled, B1–B15 + V1/V2 preserved.
