# Protected Salary Identification Audit (Phase 10A)

Date: 2026-12-07. **Audit only — no application code was changed, no
remediation implemented, no migrations/config changes, no provider
calls.** Checkpoint: `~/paysplit-checkpoints/phase10a-20261207/`
(protected, restoration verified, `.env` byte-identical by hash).
Baseline before audit tests: `go test ./... -count=1` **PASS** (all
packages, isolated embedded PostgreSQL + fake providers; the active
development database was never touched).

## Verdict (one paragraph)

**Confirmed: PaySplit cannot distinguish a genuine salary payment from
an ordinary incoming transfer into the dedicated collection account.**
Any credit that is *attributed* to a user's dedicated account — correct
channel, correct receiver, provider-verified where the path requires
it — is recorded as a "salary deposit", credited, and **automatically
split under the user's rules**, regardless of who sent it, why, when,
or whether the amount matches any expected salary. In the critical
scenario, a friend's ₦500,000 transfer triggers the full automatic
distribution (savings allocation + beneficiary payout) exactly as the
employer's ₦500,000 does. There is no salary-cycle entity to "consume"
(each deposit gets its own split execution), but economically the
friend's funds are distributed early and the rules then apply again in
full to the real salary. A temporary isolated harness test proved this
empirically (evidence below); the code trace agrees on every path.

## 1. The critical scenario — determined behaviour

Setup: user expects ₦500,000 monthly salary (50,000,000 kobo). Active
rules in the harness proof: ₦100,000 fixed to a beneficiary + 10%
savings. Friend transfers ₦500,000 to the dedicated account before
payday; employer transfers ₦500,000 afterwards.

Determined (harness-measured, §5 Audit A):

| Event | Savings wallet | Beneficiary payout | Collection balance |
|---|---|---|---|
| After friend's ₦500,000 | **+₦50,000** (10%) | **₦100,000 paid** | ₦350,000 |
| After employer's ₦500,000 | +₦50,000 more (₦100,000 total) | Another ₦100,000 paid (2 total) | ₦700,000 |

So: **yes, the friend's payment incorrectly triggers automatic
distribution** under any reasonable product definition of "salary", and
the employer's later payment distributes independently (rules apply
twice in total). Amount-matching would not have helped: the amounts are
identical by construction in this scenario.

## 2. Actual current behaviour — every distribution path

### 2.1 Paths that initiate automatic distribution

| # | Path | Trigger | Identification check before splitting? |
|---|---|---|---|
| P1 | Paystack webhook `charge.success` → `process_salary_deposit` job → `ProcessSalaryDeposit` | Signed webhook, attributed (channel + receiver, or verified fallback), recorded | **None.** Credit → split → payouts, unconditionally (business-rule errors aside) |
| P2 | Monnify reserved-account webhook → same job/service | Verified transaction + reserved-account attribution | **None** |
| P3 | Paystack discovery reconciliation (missed webhook) → `RecordDeposit` → same job | Listed tx: `dedicated_nuban` + receiver match + re-verification | **None** |
| P4 | Monnify discovery reconciliation → `RecordDepositFrom` → same job | Listed tx + verified + account-reference owner match | **None** |
| P5 | Scheduler `run_schedule` → `ExecuteScheduled` | Due schedule; amount = configured amount or **entire collection balance** | **None — draws on commingled balance, provenance-blind** (harness-proven, Audit C) |
| P6 | Manual `POST /v1/splits/execute` → `ExecuteManual` | Authenticated owner request with amount ≤ balance | N/A by design (owner intent); no deposit linkage |

Downstream payout submission/retry/failover (Phase 5/6 machinery) only
executes what P1–P6 already decided to distribute; it is not an
initiator.

### 2.2 What "salary deposit" means in this codebase today

The code's definition is purely attributional, stated in
`reconcileDeposit`'s own comment: *"a transaction is a salary deposit
only when the authorization channel is `dedicated_nuban` AND the
receiving account number equals a PaySplit collection account"*
(`internal/payout/deposit_reconcile.go`). Money arriving in the
dedicated account **is** a salary deposit by definition. Every other
field that could identify salary — sender, narration, expected amount,
payday window, employer identity — is either unparsed, dropped, or
nonexistent (see §4).

### 2.3 Amount-dependent partial behaviour

If fixed rules exceed the incoming amount, `ProcessSalaryDeposit`
credits the collection wallet, the split fails as a *business* error,
the deposit is still marked `processed`, a failure notification is
enqueued, and funds remain in collection (harness-proven, Audit B:
₦50,000 in → ₦50,000 sits in collection, 0 payouts). Percentage rules
split any amount proportionally. So small non-salary transfers are
credited-but-unsplit only when fixed rules happen to exceed them; the
credit itself is never gated.

## 3. Exact components involved

| Concern | File · function/field |
|---|---|
| Paystack webhook ingestion | `internal/webhook/service.go` · `ProcessEvent`, `processCharge` (attribution lines 351–405), `paystackEvent` struct (lines 177–198) |
| Monnify webhook ingestion | `internal/webhook/monnify.go` · `handleDeposit` (lines 111–164) |
| Deposit recording (+ enqueue) | `internal/payout/service.go` · `RecordDeposit` / `RecordDepositFrom` (134–149) — idempotent per `(provider, provider_reference)` |
| Credit + auto-split | `internal/payout/service.go` · `ProcessSalaryDeposit` (154–207): `CreditDeposit` → `splitExec.Execute{Source:"webhook", SalaryDepositID}` → `createPayouts` |
| Split computation | `internal/split/execution.go` · `Execute` (39–108) — rules math only; no identification input exists in `ExecuteInput` |
| Payout creation gates | `internal/payout/service.go` · `createPayouts` (tier ≥2 ownership gate + per-tier limits; savings allocations already applied remain) |
| Discovery reconciliation | `internal/payout/deposit_reconcile.go` · `reconcileDeposit` (Paystack, ~117–172), Monnify scan (~260–300), `ValidateDepositAttribution` (179), `CollectionAccountOwner` (192) |
| Scheduler | `internal/scheduler/service.go` · `RunDue`; handler in `internal/app/app.go` (`run_schedule`: amount = schedule amount or whole `AvailableBalance` → `ExecuteScheduled`) |
| Manual trigger | `internal/payout/service.go` · `ExecuteManual`/`execute` (210–249); route `POST /v1/splits/execute` (`internal/split/handler.go`) |
| Paystack adapter | `internal/payment/paystack/adapter.go` · `toDepositRecord` (~200–221); client structs `internal/payment/paystack/client.go` `Transaction.Authorization` (sender_name/bank/account, narration parsed) |
| Monnify adapter | `internal/payment/monnify/adapter.go` · `VerifyTransaction` (~256–271), webhook normalize (~348); client `transactionStatus` (`paymentDescription`, `customer{name,email}` parsed) |
| Gateway record | `internal/payment/gateway/models.go` · `DepositRecord.SenderName` (line 187) — **populated by Paystack adapter, consumed nowhere** (grep: definition + assignment only) |
| Schema | `migrations/00001_core_schema.sql` · `salary_deposits` (user_id, amount_kobo, provider, provider_reference UNIQUE, status ∈ received/processing/processed/failed, paid_at, raw_event jsonb, timestamps); `split_executions.salary_deposit_id` **UNIQUE** (one execution per deposit); `split_executions.source` ∈ webhook/manual/scheduled |

There is **no** salary-cycle table, expected-amount/payday configuration,
employer allowlist, or sender column anywhere in `internal/` or
`migrations/` (grep-clean for `employer|payroll|expected.*salary|
salary_cycle|payday`).

## 4. Available provider evidence — and its limits

| Evidence | Paystack webhook | Paystack verify/list | Monnify webhook | Monnify verify/list |
|---|---|---|---|---|
| Reference, amount, status, paid_at | ✅ parsed | ✅ | ✅ | ✅ |
| Receiver attribution (channel / account ref) | ✅ parsed + checked | ✅ | ✅ (product.reference) | ✅ |
| Customer email/code | ✅ | ✅ | ✅ email | ✅ email (+name parsed, dropped) |
| **Sender name** | ❌ not in webhook struct | ✅ parsed (`authorization.sender_name`), mapped to `DepositRecord.SenderName`, **never read** | ❌ | ⚠️ `customer.name` parsed in client struct, **dropped by adapter** |
| **Sender bank / account** | ❌ | ⚠️ parsed in client, **dropped by adapter** | ❌ | ❌ not mapped (`accountDetails` kept as `any`, unused) |
| **Narration / description** | ❌ not parsed | ⚠️ parsed in client (`authorization.narration`), **dropped by adapter** | ❌ (`reason` field exists on transfer events, not deposit identification) | ⚠️ `paymentDescription` parsed, **dropped by adapter** |
| Metadata | raw payload stored | `Metadata` raw json kept on client struct only | raw payload stored | — |

Limits that matter for any remediation:

1. **Webhook-trust asymmetry (Paystack):** when the signed payload
   already carries channel+receiver, `processCharge` does *not*
   re-verify with the provider (verification only runs when attribution
   fields are missing). Sender evidence from the *verify* response
   therefore isn't even fetched on the happy path today.
2. **Sender name is a bank-account name, not a verified employer ID.**
   It can vary (payroll processor names, personal accounts paying
   "salary", name-format differences). No sandbox evidence was captured
   for what sender_name looks like on a genuine salary credit — the
   Monnify simulator is blocked (B1) and no Paystack sandbox salary
   credit was recorded in prior phases. Reliability is **suspected,
   not proven**.
3. **Narration is sender-controlled free text** — a friend can write
   "Salary for June" and an employer can write anything else. It is at
   best a weak corroborating signal, never an identifier alone.
4. **Monnify evidence is thinner:** no sender-name mapping exists at
   all today; `customer` on reserved-account listing is an email string.
5. `raw_event` retention means the *full* signed payload is stored —
   if a provider includes sender fields in webhooks, they are in the
   JSON but no code extracts or queries them.

## 5. Test evidence (this audit)

Method: temporary harness test file using the existing fake-provider
harness (`tests/harness_test.go`: fake Paystack with seeded dedicated
transactions, signed webhooks through the real HTTP stack, worker
`drainJobs`), run against isolated embedded PostgreSQL. **The harness
file was removed after the audit** (no-code-change restriction); its
scenarios/assertions are reproduced here verbatim in substance.
Baseline full suite PASS before audit tests; ledger asserted balanced
in every scenario (`requireLedgerBalanced`).

| Audit test | Scenario | Measured result |
|---|---|---|
| A `FriendBeforeEmployer` | Rules: ₦100k fixed to beneficiary + 10% savings. Friend ₦500k → drain → employer ₦500k → drain | After friend: savings ₦50,000, 1 payout success (₦100k), collection ₦350,000, 1 execution. After employer: savings ₦100,000 total, 2 payouts, 2 executions, collection ₦700,000, 2 deposits. **Friend money distributed in full; employer distributes again independently** |
| B `SmallNonSalaryFixedRule` | ₦400k fixed rule; ₦50k arrives | Credited to collection (₦50,000), deposit `processed`, 0 payouts (business split-error path) |
| C `ScheduledConsumesUnattributedBalance` | ₦500k arrives with no rules (sits in collection); then 10% savings rule + monthly ₦500k schedule forced due | Scheduled execution runs (`source='scheduled'`) and allocates ₦50,000 to savings from the unattributed balance |

Existing-suite evidence relied on (unchanged, PASS in baseline):
duplicate deposit credited once (`TestDuplicateSalaryWebhook`),
concurrent deposit processing exactly-once
(`TestConcurrentDepositProcessing`), concurrent scheduler claims
(Phase 7), manual execution idempotency, tier-gated payout creation.

### Edge-case determinations

| Edge case | Determination | Basis |
|---|---|---|
| Non-salary ₦500k == salary amount | **Triggers full distribution** | Audit A (harness) |
| Non-salary on payday | Triggers — no payday/window logic exists in any deposit path | Trace (§2) |
| Misleading narration ("Salary for June" from a friend) | Narration is not parsed on webhook paths and is dropped by adapters; it neither helps nor hinders — the transfer splits anyway | Trace: `paystackEvent` struct, `toDepositRecord`, Monnify normalize |
| Early / late salary | Irrelevant — any date triggers | Trace: no date/window checks in `ProcessSalaryDeposit` or attribution |
| Variable / partial salary | Percentage rules split proportionally; fixed rules > amount → credited, marked processed, unsplit (funds remain) | Audit B + `isBusinessSplitError` path in `ProcessSalaryDeposit` |
| Reimbursements / bonuses | Indistinguishable from salary; split identically | Trace (same mechanism as Audit A) |
| Missing sender information | **Still credits and splits** — harness payloads carry no sender evidence at all | Audit A/B/C |
| Multiple employers | Each attributed deposit splits independently (one execution per deposit, `salary_deposit_id` UNIQUE) | Audit A second deposit + schema |
| Duplicate deposits | Protected: `(provider, reference)` unique, webhook event dedupe, one execution per deposit | Existing suites (above) |
| Concurrent deposits | Same deposit: processed once (row lock). Two distinct deposits (friend+employer racing): both split; credits serialize on wallet lock | Existing `TestConcurrentDepositProcessing` + trace of `GetDepositForUpdate`/`CollectionWalletForUpdate` |
| Manual distribution bypass | `ExecuteManual` is owner-authenticated and balance-based with no identification — by-design user override today; any future gate must explicitly decide its status | Trace (§2 P6) |

## 6. Confirmed vulnerabilities vs suspected risks

**Confirmed (harness-measured + traced):**

- **V1 — Automatic distribution of non-salary dedicated-account credits.**
  Any attributed transfer (friend, reimbursement, bonus, mistaken
  payment) is split and paid out per current rules immediately.
  Severity is product-dependent (funds still go to the user's *own*
  savings/beneficiaries — this is mis-timing/misclassification, not
  theft), but it defeats the stated purpose of automatic salary
  distribution and can surprise users (e.g. a friend's emergency
  ₦500k instantly sends ₦100k to a beneficiary).
- **V2 — Scheduled execution spends provenance-blind balance.** Money
  credited but unsplit (Audit B/C shape) can later be consumed by
  `run_schedule` executions, including whole-balance schedules.

**Suspected / unproven (needs provider evidence before designing on it):**

- **S1 — Sender-name matching as discriminator.** Paystack exposes
  `sender_name` on verify/list responses; whether it reliably names
  the *employer* (vs payroll processor, vs a person's account) is
  unverified — no salary-credit sandbox capture exists (B1/B2).
- **S2 — Narration as signal.** Forgeable free text; at most corroboration.
- **S3 — Amount/timing heuristics.** Audit A is a constructed
  counterexample: identical amount, plausible timing. Heuristics alone
  would false-positive the friend and false-negative variable salaries.
- **S4 — Monnify sender evidence availability.** Client parses
  `paymentDescription`/`customer.name` but drops them; whether Monnify
  populates them for reserved-account credits is unknown (simulator blocked).

**Not vulnerabilities (working as designed / protected):** duplicate or
concurrent processing of the *same* deposit; cross-user attribution
(receiver must match the credited user's own collection account);
manual execution by the account owner; crediting the collection wallet
itself (the money did arrive — accounting correctness is preserved;
only the automatic *distribution* decision is indiscriminate).

## 7. Minimal, backward-compatible remediation proposal (for Phase 10B — NOT implemented)

Design goal: never break today's flows by default; identify salary with
*explicit, user-controlled* evidence; quarantine-of-distribution (never
of credit) for unidentified deposits.

**Step 1 — Capture evidence (shadow mode, no behaviour change).**
Extend gateway `DepositRecord` with `SenderBank`, `SenderBankAccountNumber`,
`Narration` (Paystack adapter already parses all three; Monnify adapter
maps `customer.name`→SenderName and `paymentDescription`→Narration).
Persist a sender snapshot on the deposit (new nullable columns via a
*future* migration — none added here): `sender_name`, `sender_bank`,
`sender_account_number` (masked last-4 at most), `narration`, plus
`identification_status` defaulting to `'unidentified'`. Parse sender
fields from webhook payloads where present; fetch verification-response
sender fields when verification already runs. Existing deposits stay
`unidentified` = legacy behaviour.

**Step 2 — Opt-in employer identification.** User configures one or more
trusted senders (normalized name and/or sender account+banks, exact and
contains matchers). Deposits whose snapshot matches a trusted sender are
classified `identified_salary` and follow today's automatic path
byte-for-byte. **Default for users who never opt in: current behaviour
unchanged** (feature is additive).

**Step 3 — Distribution gate for identified mode.** When a user enables
"salary identification", unattributed/unidentified deposits are still
*credited* (accounting truth) but their split execution is deferred:
deposit marked processed-with-hold (new status via additive migration),
funds remain in collection, user notified ("₦X received — not recognised
as salary; distribute manually or add sender"). Manual execute remains
the explicit override. Optional secondary signals (expected-amount range,
payday window) may *boost* classification confidence but should never be
sole gates (S3).

**Step 4 — Scheduler provenance.** The hard part: collection balance is
fungible. Minimal viable rule: scheduled executions may only distribute
up to the user's *identified-and-undistributed* balance, derived from
ledger postings tagged by deposit classification (or a maintained
counter). Whole-balance schedules must be redefined under identification
mode. This needs careful design in 10B — it is the largest regression
surface.

**Alternatives considered and set aside:** amount+window heuristics alone
(false positives per Audit A); narration keywords (forgeable, S2);
hold-everything-for-manual-confirmation (kills the automatic feature);
sender allowlist without the distribution gate (identification without
consequence — cosmetic).

### Affected components (10B estimate)

`internal/payment/gateway/models.go` (DepositRecord fields),
`internal/payment/paystack/{client,adapter}.go` +
`internal/payment/monnify/{client,adapter}.go` (preserve fields),
`internal/webhook/{service,monnify}.go` (parse + pass sender snapshot),
`internal/payout/{service,models,repository,deposit_reconcile}.go`
(persist snapshot, classification, gate in `ProcessSalaryDeposit`),
`internal/scheduler` + `internal/app` schedule handler (provenance cap),
`internal/split` (only if execution input gains classification),
new user-facing config surface (employer senders CRUD) + OpenAPI/Postman,
new migration (additive columns/table), notifications, tests mirroring
Audit A/B/C. No existing migration, API contract, or ledger shape changes.

### Regression risks

- Existing suites assume any attributed deposit auto-splits — gate must
  default-off so they stay green; identified-mode tests are additive.
- Monnify sender evidence may be absent → identification mode on Monnify
  would quarantine everything (fail-open needed per provider until S4 is
  resolved with sandbox evidence).
- Employer sender-name variance (payroll processor renames) → false
  quarantines; mitigated by user-editable allowlist + manual override.
- Scheduler provenance counter drift vs ledger — must be derived, never
  independently mutated, or reconciled.
- Notification volume on quarantined deposits.

### Rollback strategy

Feature-flagged (`SALARY_IDENTIFICATION_ENABLED`, default off) at the
`ProcessSalaryDeposit` gate: flag off = exact current behaviour,
including for deposits recorded while the flag was on (classification is
advisory metadata). Snapshot columns are nullable and ignored when off.
Rollback = redeploy previous binary + flag off; no data migration
reversal needed (additive schema only). Manual/scheduled paths need no
rollback handling beyond the flag (scheduler cap lifts with the flag).

## 8. Restrictions compliance

Checkpoint taken and restore-verified; baseline full suite PASS before
audit tests; isolated embedded-PostgreSQL harness only; **active
database untouched**; temporary harness file removed after measurement
(git tree shows no new code); no migrations, config changes, provider
calls, commits/branches/pushes/deploys; automatic failover still
disabled, MFA still enabled; blockers B1–B15 unchanged (this audit adds
no new external dependency — its provider-evidence questions S1/S4 are
exactly B1/B2-gated).

**Stopping here for owner approval before Phase 10B**, per instructions.
The decision needed: approve the sender-evidence + opt-in identification
design direction (§7), including the scheduler-provenance question,
before any remediation is implemented.
