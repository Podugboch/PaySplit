# Phase 10C.3 Implementation Report — Automatic Distribution Protection

Date: 2026-12-07. Checkpoint: `~/paysplit-checkpoints/phase10c3-20261207/`
(restore verified, `.env` byte-identical). Baseline targeted tests PASS
before changes. Active database never touched; fake providers only.
Failover disabled, MFA enabled — untouched. **V1/V2 remain release
blockers until complete lifecycle integration + regression acceptance
(10C.4)** — this stage enforces the gates but does not close them.

## Mandatory prerequisite: Tier-A evidence audit (outcome: DISABLED)

Exact evidence traced in the actual implementation:

| Provider | Purpose-bearing field | Exact origin | Authentication | Verdict |
|---|---|---|---|---|
| Paystack | `authorization.narration` on verify/list responses (`client.Transaction.Authorization.Narration` → adapter `DepositRecord.Narration` since 10C.2) | Free text typed by the sender in their own banking app, relayed in the provider's transaction record | Record *integrity* is authenticated (signed webhook + authenticated verify fetch); **purpose is not** — the sender controls the text | ❌ Ordinary narration. Never qualifies |
| Paystack | `authorization.sender_name` / `sender_bank` / `sender_bank_account_number` | Sending account's bank-reported identity fields | Provider-attested sender *account* facts | ❌ Identity ≠ purpose (design req. 4) |
| Paystack | `metadata` (raw, on client `Transaction`) | Receiver-side custom data for Paystack-initiated charges; no inbound-payroll semantics in our structs | Not a sender purpose attestation | ❌ Not used |
| Monnify | `paymentDescription` → `Narration`; `customer.name` → `SenderName` (adapter, since 10C.2) | Sender-entered description on the reserved-account credit | Same class as Paystack narration | ❌ Ordinary narration |
| Monnify | Sender account number | **Not mapped** (S4) — no fingerprint available | — | ❌ Absent |

**Conclusion:** neither provider, as integrated, offers authenticated
payroll-purpose evidence. Automatic classification is therefore
**disabled for both providers**: `EnrichAndClassify` now only captures
evidence snapshots (fail-closed `awaiting_confirmation`); eligibility
requires explicit deposit-specific owner confirmation (Route B).
Mock narration fixtures exist only inside tests. Payroll sources remain
useful records (grouping, display, future structured-evidence hooks)
but matching one never auto-eligible-ifies anything.

## Enforcement paths (what actually gates now)

1. **Automatic deposit distribution** (`ProcessSalaryDeposit`, fed by
   Paystack webhook, Monnify webhook, and both discovery reconcilers):
   credit always posts exactly once; splitting runs only when
   `classification_status = salary_eligible`. Otherwise the deposit is
   marked processed-held with a user notification — timing/orderproof:
   the gate reads locked classification state inside the job tx, never
   job ordering. On later confirmation, the confirm tx enqueues a
   re-drive of the same job; the re-drive distributes only
   `amount − provenance-consumed` and is execution-exists-guarded
   (exactly-once preserved under duplicates/races).
2. **Scheduled distributions** (`run_schedule` → `ExecuteScheduled`):
   identified-only, profile-scoped when set; whole-balance schedules now
   request the identified bucket, never the wallet balance. Shortfall →
   **skip-and-notify** (no execution row), unless the schedule explicitly
   sets `allow_partial_distribution`, in which case exactly the
   identified portion executes. Unconfirmed funds are never supplemented.
3. **Manual execution** (semantics preserved): general manual splits
   consume provenance unconfirmed-first, then identified, in the same
   tx as split+payouts; insufficient provenance (drift) fails the whole
   execution closed. Explicit deposit/profile *selection* fields are
   deferred to 10C.4 (documented gap below) — no authorization expansion.
4. **Atomic provenance consumption:** every automatic/scheduled/manual
   split consumes exactly the moved amount (succeeded savings legs +
   payout amounts actually reserved) via `salaryid.Consume` inside the
   split transaction (execution-id linked, deposit-level entries).
   Remainder stays identified-unconsumed. `RetryTx` wraps distribution
   transactions per the §5.6 lock-order analysis.
5. **Failure/retry lifecycle hooks (minimal, not a redesign):** terminal
   payout failure and provider-reversal credit-backs restore provenance
   to the original deposits/buckets (`RestoreForExecution`, entry-linked,
   once-only); `RetryPayout` re-consumes exactly the restored portions
   for that payout. Ambiguous intents stay consumed/reserved until
   terminal, as before.

## Changed files

| File | Change |
|---|---|
| `internal/salaryid/classify.go` | Tier-A auto-allocation removed; enrichment = snapshot only (audit above); trigger const |
| `internal/salaryid/service.go` | Entry-derived `bucketAvailable` (bugfix: availability from entries, not amounts); aggregate unconfirmed fallback in `Consume` (historical backfill pool); `LockBalances`/`AvailableForBucket`/`DepositConsumedTotal` exports |
| `internal/salaryid/restore.go` | **New.** `RestoreForExecution` over `RestoreAmount` (partial, entry-linked) |
| `internal/salaryid/handlers.go` | Confirm-salary enqueues distribution re-drive in the confirm tx (queue wired) |
| `internal/payout/service.go` | `ProcessSalaryDeposit` gate + re-drive + atomic consumption; `execute()` scheduled skip/partial + manual bucket consumption (RetryTx); `ExecuteScheduled` options; failure/reversal restore hooks; retry re-consume; `ErrScheduleInsufficientIdentified` |
| `internal/payout/models.go`, `repository.go` | `SalaryDeposit.ClassificationStatus`; `ExecutionExistsForDeposit`, `SumPayoutsForExecution` |
| `internal/scheduler/{models,repository,service,handler}.go` | `allow_partial_distribution` + `payroll_source_id` additive fields end-to-end |
| `internal/app/app.go` | Scheduler handler passes provenance options, skip-and-notify handling; salaryid handler gets the real queue |
| `docs/openapi.yaml` | Schedule schema fields; narration-pattern description corrected (never auto-classifies) |
| `tests/salaryid_engine_test.go` | T1/T2/T3/T6 updated to Tier-A-disabled expectations (stronger, documented) |
| `tests/salaryid_gate_test.go` | **New.** G1 friend→employer lifecycle, G2 scheduler skip/partial, G3 manual unconfirmed-first + remainder allocation, G4 out-of-order/delayed classification + duplicate process, G5 failed-confirm rollback |
| `tests/harness_test.go` | `confirmAwaitingDeposits` / `recordAndConfirmDeposit` helpers |
| `tests/{money,resilience,resilience_gateway,webhook_resilience,reconciliation,automation,phase7,f1_monnify_collection,worker_resilience,kyc_security_remediation,routing,f4_verification,f2_mapping,crash_process}_test.go` | Setup-only adaptations: owner-confirm deposits before distribution (assertions preserved), job-count loops run-until-condition, Tier-1/unverified expectations strengthened to held-before-split |

No existing assertion was weakened; the only expectation *changes* are
the documented behaviour changes (Tier-1/unverified now held before
splitting instead of failing allocations; trusted-source deposits now
require per-deposit confirmation instead of auto-classifying).

## Test results (actual, 2026-12-07)

- New gate suite `TestSalaryIdGate` (5 tests + scheduler subtests): **PASS**
  — friend ₦500k held (0 savings/payouts, unconfirmed ₦500k), employer
  confirms → distributes once; scheduler skip (0 executions) / partial
  with preference; manual consumes unconfirmed-first then confirm
  allocates only remainder (savings ₦95k exact); out-of-order process →
  held → confirm → exactly one execution, duplicate process no-op;
  failed confirm rolls back (no source, still awaiting).
- Updated engine suite `TestSalaryIdEngine` (7 tests): **PASS** under
  Tier-A-disabled semantics.
- Primitives `go test ./internal/salaryid/` + `-race`: **PASS**.
- `go test -race ./tests/ -run TestSalaryIdGate|TestSalaryIdEngine`: **PASS**.
- Real-process crash recovery (`PAYSplit_PROCESS_CRASH_TEST=1
  TestProcessCrashRecovery`, confirm step added via real API): **PASS** (71.2s).
- **Full suite** `go test ./... -count=1`: **PASS** (all packages;
  tests 149.5s) · `go vet ./...` clean · `gofmt` clean.

## Remaining integration gaps (10C.4)

1. **Manual selection API** (`salary_deposit_id` / `payroll_source_id`
   on execute) — designed in 10B §5.3, deferred; general manual path is
   bucket-ordered but not deposit-selectable yet.
2. **Monnify sender evidence** still absent (no sender account → no
   fingerprint → Route-B only; S4/B1-gated).
3. **Reversal lifecycle:** `ReversalDebit` primitive exists; no
   provider reversal *detector* is wired (D6 spike pending B1/B2
   sandbox evidence); incoming-reversal ledger compensation is 10C.4.
4. **Held-deposit notifications** exist for the automatic path;
   scheduler-skip notification is best-effort in the handler; a
   dedicated `deposit_awaiting_confirmation` notification kind is not
   yet emitted by the classifier.
5. **Counter-vs-wallet drift sensor:** provenance reconciliation checks
   entries internally; a periodic wallet-vs-provenance alert belongs to
   full lifecycle integration.
6. **Historical confirmed deposits** whose legacy splits already spent
   wallet funds have `consumed_kobo=0` provenance-wise; the
   execution-exists guard blocks owner confirmation, and entry-derived
   availability blocks allocation of unattributable amounts — but a
   one-time activation reconciliation report is still owed in 10C.4.

**Stopping after Phase 10C.3 for owner approval.** V1/V2 remain open
release blockers until 10C.4 completes lifecycle integration and
regression acceptance. Failover disabled, MFA enabled, B1–B15 preserved.
