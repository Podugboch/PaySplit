# Protected Salary Identification — Solution Design (Phase 10B)

Date: 2026-12-07. **Design only. No code, migrations, configuration, or
data were changed in this phase; no provider calls were made.** Input:
`docs/SALARY_IDENTIFICATION_AUDIT.md` (accepted). Release blockers
carried into this design: **V1** indiscriminate automatic distribution
of non-salary dedicated-account credits; **V2** provenance-blind
scheduled distribution. Blockers **B1–B15 are all preserved** (§12) —
nothing here assumes them away; several design points explicitly depend
on B1/B2 evidence gaps.

## 0. Design principles (from the mandatory requirements)

1. **Credit ≠ distribution.** Crediting a verified, attributed deposit
   to the collection wallet is accounting truth and stays unconditional
   and exactly-once. *Distribution eligibility* is a separate,
   classification-gated decision.
2. **No single-signal classification — and no signal-combination short
   of authenticated purpose evidence.** Amount, date, narration, or
   sender name — alone *or in casual combination* (trusted sender +
   matching amount/narration) — can never prove salary. A trusted
   employer *account* alone does not prove payment *purpose*.
   Automatic eligibility requires **authenticated payroll-purpose
   evidence** (§3.2, Tier A) **or explicit deposit-specific owner
   confirmation**. Whenever evidence is missing or insufficient, the
   deposit fails closed to `awaiting_confirmation`. (Phase 10B final
   refinement, decision 3 — this supersedes the looser either/or
   corroboration model in the first 10B draft.)
3. **Missing evidence ⇒ held, not guessed.** Insufficient/authoritative-
   missing evidence lands in `awaiting_confirmation`; only the owner can
   release it (as salary, as non-salary, or via manual distribution).
4. **Provenance is money-like.** Identified funds are tracked with the
   same exactly-once, locked, ledger-adjacent discipline as balances.
   Automatic and scheduled paths may only spend identified, unconsumed,
   unreserved provenance. Manual distribution is an explicit owner
   action with its own provenance consumption record.
5. **Safe default is the enforcement state.** Indiscriminate splitting
   is the *rollback-forbidden* state (§9), not the default.
6. **Additive only.** New tables/columns/endpoints; no edits to existing
   migrations, ledger shapes, intent lifecycle, routing, KYC, or worker
   fencing. Existing behaviour is preserved *except* the V1/V2 paths
   this design exists to close.

## 1. Minimal architectural changes

Five additions, each confined to existing seams:

| # | Change | Seam (existing code) |
|---|---|---|
| C1 | **Sender-evidence capture**: extend `DepositRecord` with `SenderBank`, `SenderBankAccountNumber`, `Narration`; Paystack adapter populates them (already parsed in `client.Transaction.Authorization`); Monnify adapter maps `customer.name`→`SenderName`, `paymentDescription`→`Narration`; webhook structs parse sender fields when present | `gateway/models.go`, both adapters, both webhook services |
| C2 | **Deposit classification + snapshot**: `salary_deposits` gains classification columns (§2); every recorded deposit gets an immutable evidence snapshot + `classification_status`, starting at `pending_evidence` | `payout.RecordDepositFrom`, webhook/reconcile call sites (signature gains an evidence struct, backward-compatible internal change) |
| C3 | **Provenance buckets**: per-user counter row + append-only provenance entries; deposits credit the *unconfirmed* bucket first; classification to salary moves amounts to *identified* via a provenance entry | New `internal/salaryid` package (repository+service) to avoid bloating `payout` |
| C4 | **Distribution gate**: `ProcessSalaryDeposit` credits (unchanged), then distributes **only** the deposit's identified-and-unconsumed amount; `run_schedule` handler caps at identified-unconsumed; manual execute consumes provenance explicitly (§5). Split engine itself untouched | `payout/service.go`, `app.go` scheduler handler |
| C5 | **Owner confirmation API + payroll sources**: trusted-payroll-source CRUD + deposit confirm endpoints (§6) | New handlers in `internal/salaryid`, wired in `app.go` |

Deliberately *not* changed: ledger posting shapes (`CreditDeposit`,
`Transfer`, `DebitForPayout`, `ReversePayout` keep their semantics —
provenance entries are a parallel audit/sub-balance layer keyed to the
same transactions), payment-intent/routing machinery, KYC/tier gates,
worker queue/leases, webhook signature/dedupe logic, discovery
reconciliation attribution rules.

## 2. Proposed additive schema & migration strategy

One new migration (**00013**, proposed — not created in 10B), additive
only, transactional (existing migration runner + advisory lock):

```sql
-- Deposit-level classification (salary_deposits): all nullable/defaulted
classification_status text NOT NULL DEFAULT 'awaiting_confirmation'
  CHECK (classification_status IN
    ('pending_evidence','awaiting_confirmation','salary_eligible',
     'non_salary_confirmed','held_reversed')),
sender_name            text,            -- snapshot, provider-reported
sender_bank            text,
sender_account_last4   text,            -- display only; matching uses fingerprint
sender_fingerprint     text,            -- HMAC-SHA256 hex, see §3 (never raw number)
narration              text,
identified_kobo        bigint NOT NULL DEFAULT 0 CHECK (identified_kobo >= 0),
consumed_kobo          bigint NOT NULL DEFAULT 0 CHECK (consumed_kobo >= 0),
classification_reason  text,
classified_at          timestamptz;
-- + payroll_source_id added by a later ALTER in the same migration,
-- after payroll_sources exists (employer/profile isolation, §5.5):
-- ALTER TABLE salary_deposits ADD COLUMN payroll_source_id uuid
--   REFERENCES payroll_sources(id) ON DELETE SET NULL;

-- Owner-confirmed trusted payroll sources (one employer pattern each)
CREATE TABLE payroll_sources (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider text NOT NULL,                       -- 'paystack' | 'monnify'
  sender_fingerprint text NOT NULL,             -- HMAC of normalized account no.
  sender_bank text,                             -- nullable; part of source match when set
  display_name text NOT NULL,                   -- ownerlabel e.g. 'Acme Ltd payroll'
  narration_pattern text,                       -- nullable; substring, case-insens.
  amount_min_kobo bigint, amount_max_kobo bigint, -- nullable; advisory/display only, never eligibility (§3.2)
  is_active boolean NOT NULL DEFAULT true,
  confirmed_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX payroll_sources_user_provider_fp_pattern
  ON payroll_sources (user_id, provider, sender_fingerprint,
                      (COALESCE(narration_pattern,'')));

-- Per-user provenance counters (the spendable sub-balances)
CREATE TABLE user_provenance_balances (
  user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  identified_unconsumed_kobo   bigint NOT NULL DEFAULT 0 CHECK (identified_unconsumed_kobo >= 0),
  unconfirmed_unconsumed_kobo  bigint NOT NULL DEFAULT 0 CHECK (unconfirmed_unconsumed_kobo >= 0),
  deficit_kobo bigint NOT NULL DEFAULT 0 CHECK (deficit_kobo >= 0),  -- reversal overhang (§5.4)
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Append-only provenance ledger (derived-audit; counters are its cache)
CREATE TABLE provenance_entries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  salary_deposit_id uuid REFERENCES salary_deposits(id) ON DELETE RESTRICT,
  payroll_source_id uuid REFERENCES payroll_sources(id) ON DELETE SET NULL,
  split_execution_id uuid REFERENCES split_executions(id) ON DELETE RESTRICT,
  kind text NOT NULL CHECK (kind IN ('credit_unconfirmed','reclassify_to_identified',
     'reclassify_to_non_salary','consume_identified','consume_unconfirmed',
     'restore_identified','restore_unconfirmed','reversal_debit')),
  bucket text NOT NULL CHECK (bucket IN ('identified','unconfirmed')),
  amount_kobo bigint NOT NULL,                  -- signed within bucket semantics
  reference text NOT NULL UNIQUE,               -- idempotency anchor
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Classification audit trail
CREATE TABLE deposit_classification_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  salary_deposit_id uuid NOT NULL REFERENCES salary_deposits(id) ON DELETE RESTRICT,
  from_status text, to_status text NOT NULL,
  actor text NOT NULL,                          -- 'system:<rule>' | 'user:<id>' | 'migration'
  payroll_source_id uuid REFERENCES payroll_sources(id) ON DELETE SET NULL,
  reason text, created_at timestamptz NOT NULL DEFAULT now()
);
```

-- Scheduler partial-execution preference (default skip; decision 1)
ALTER TABLE salary_schedules
  ADD COLUMN allow_partial_distribution boolean NOT NULL DEFAULT false,
  ADD COLUMN payroll_source_id uuid REFERENCES payroll_sources(id) ON DELETE SET NULL;
-- (payroll_source_id on schedules scopes the run to one employer's
-- identified funds, §5.2 step 3; NULL = all identified profiles)

**Backfill (same migration, one transaction):**

- All existing deposits: `classification_status='awaiting_confirmation'`,
  identified/consumed = 0 (consumed-by-past-splits is *not* rewritten —
  §8). Sender columns stay NULL (evidence was never captured; never
  fabricated retroactively).
- `user_provenance_balances`: one row per user with a collection wallet;
  `identified=0`, `unconfirmed = wallets.available_balance` snapshot
  (available, not reserved — reserved payout funds are already out of
  available balance via `DebitForPayout`), `deficit=0`.
- Index `salary_deposits(user_id, classification_status, created_at)`.

**Compatibility:** every new column is nullable or defaulted; old binary
ignores them (matters only for the §9 rollback discussion). No existing
column type/constraint changes. Migration `down` (if ever needed) drops
only the new objects; the supported rollback is forward-fix + flag (§9),
not schema reversal.

## 3. Classification state machine

### 3.1 Deposit classification lifecycle

```mermaid
stateDiagram-v2
    [*] --> pending_evidence: deposit recorded<br/>(credit posted to unconfirmed)
    pending_evidence --> awaiting_confirmation: evidence snapshot complete<br/>but no confirmed payroll rule match
    pending_evidence --> awaiting_confirmation: evidence incomplete after<br/>bounded enrichment retries
    pending_evidence --> salary_eligible: Tier-A purpose evidence<br/>matches confirmed payroll rule (§3.2)
    awaiting_confirmation --> salary_eligible: owner confirms as salary<br/>(optionally creates payroll rule)
    awaiting_confirmation --> non_salary_confirmed: owner confirms non-salary
    salary_eligible --> non_salary_confirmed: owner reclassifies<br/>(pre-distribution only)
    salary_eligible --> held_reversed: provider reversal confirmed
    awaiting_confirmation --> held_reversed: provider reversal confirmed
    non_salary_confirmed --> salary_eligible: owner reclassifies<br/>(pre-distribution only)
    note right of salary_eligible
        identified_kobo = amount − consumed
        eligible for automatic + scheduled distribution
    end note
    note right of awaiting_confirmation
        credited, never auto-distributed
        manual distribution remains possible
    end note
```

`processed/failed` deposit *processing* status (existing) is orthogonal:
a deposit can be `processed` (credited) while its classification is
`awaiting_confirmation`. Distribution state is derived:
`eligible_remaining = identified_kobo − consumed_kobo` on
`salary_eligible` deposits, mirrored by the user counter.

### 3.2 What may (and may not) make a deposit `salary_eligible` (decision 3)

Automatic eligibility requires **authenticated payroll-purpose evidence**
(Tier A below) — full stop. There are exactly two routes to
`salary_eligible`:

**Route A — authenticated payroll-purpose evidence (automatic).** ALL of:

1. **Complete authoritative evidence snapshot** (§4) obtained from the
   provider's *verified transaction record* (verify/list response behind
   the signed webhook — never the webhook payload alone): sender
   account fingerprint present, provider-verified success, attribution
   already satisfied by existing paths.
2. **Trusted payroll source match** — an *active, owner-confirmed*
   `payroll_sources` row for this user+provider whose
   `sender_fingerprint` equals the deposit's, and bank matches when the
   rule specifies a bank. (Identity of the paying account only.)
3. **Authenticated purpose match** — a purpose-bearing field **in that
   verified record** (Paystack `authorization.narration`; Monnify
   `paymentDescription`/structured metadata where present) matches the
   *owner-registered purpose pattern* for that payroll source (default:
   case-insensitive substring, e.g. `"salary"`, `"payroll"`, or the
   employer's payroll reference token; decision D4). "Authenticated"
   means the evidence is provider-attested (fetched via the authenticated
   verify API and consistent with the signed webhook), bound to the
   trusted sender fingerprint, and matched against a pattern the owner
   registered in advance — it is **not** sender-intent proof, and the
   residual risk (the employer account holder deliberately labelling a
   reimbursement as salary) is stated in §3.3 rather than hidden.

Amount range, where configured on the rule, is **advisory only** (shown
to the owner, used for notifications) and plays no part in eligibility.

**Route B — explicit deposit-specific owner confirmation.** The owner
confirms *this deposit* as salary via `POST /v1/salary-deposits/{id}/confirm-salary`.
This is always sufficient, requires no purpose evidence, and reclassifies
only that deposit (plus, optionally at the owner's explicit choice,
creates/updates a payroll rule defining the Tier-A pattern future
deposits must match — the rule never auto-eligible-ifies anything by
itself; future deposits still need Route A evidence against that pattern).

**Everything else fails closed** to `awaiting_confirmation`, including:
trusted sender but purpose field absent/empty/non-matching; trusted
sender + matching amount but no purpose match; perfect amount/date/
narration resemblance from an untrusted sender; evidence enrichment
exhausted (§4); Monnify deposits whose provider record carries no
purpose field at all (S4 — Route B only until evidence exists).

**First occurrence is always Route B.** A new sender, or a known trusted
sender whose purpose field doesn't match the registered pattern, lands
in `awaiting_confirmation` with a notification: *"₦500,000 received from
ACCOUNT •••1234 (Acme Ltd). Confirm as salary?"* Confirming that deposit
(Route B) and registering its purpose pattern is what makes *future*
matching deposits Route-A eligible. Bonuses/reimbursements from the
payroll account whose purpose text doesn't match the salary pattern stay
held until the owner decides — per deposit.

### 3.3 Honest limits of Tier-A evidence

Tier-A purpose evidence is provider-attested, not intent-proof: whoever
controls the trusted payroll account controls its narration field. The
design therefore treats Route A as *owner-governed trust in an account +
a purpose convention*, with three mitigations: (1) the pattern is
owner-registered, never inferred by the system; (2) any deviation
(new narration shape, missing purpose field) drops to Route B; (3) every
auto-classification is audited (`deposit_classification_events` with rule
id) and reversible by the owner for the unconsumed portion (§3.1). If
the owner requires stronger proof than this, the only honest upgrade is
Route-B-for-every-deposit (configure the payroll source with no Tier-A
pattern) — supported by design, at UX cost.

### 3.4 Provenance buckets (the spendable view)

Per user, every credited kobo sits in exactly one bucket:

- **identified_unconsumed** — from `salary_eligible` deposits, minus
  consumptions/restores. Spendable by automatic (webhook-triggered) and
  scheduled distributions.
- **unconfirmed_unconsumed** — everything else credited (awaiting
  confirmation, non-salary-confirmed, historical balances §8, remainders
  of partially-consumed unconfirmed deposits). Spendable **only** by
  explicit manual distribution (and by nothing else).
- **deficit_kobo** — reversal overhang (§5.4); while > 0, identified
  bucket is treated as reduced kobo-for-kobo (distributions blocked
  until covered by new identified credits).

Invariant (asserted in tests, maintained transactionally):
`identified + unconfirmed + deficit_corrected_consumed ≡ collection
available + reserved-for-payouts` reconciles against wallet projection +
payable account at the provenance-entry level; counters are a locked
cache of entry sums per bucket.

## 4. Provider evidence requirements

Classification consumes only **authoritative, provider-verified**
evidence. Per provider:

| Field | Paystack | Monnify |
|---|---|---|
| Sender account no. | `authorization.sender_bank_account_number` on verify/list responses (parsed in client today, dropped by adapter — C1 fixes) | Not in current client structs; `accountDetails` is `any` — **unknown availability (S4/B1-gated)** |
| Sender name / bank | `authorization.sender_name` / `sender_bank` (parsed, name kept, bank dropped) | `customer.name` parsed in `transactionStatus`, dropped by adapter |
| Narration/description | `authorization.narration` parsed, dropped | `paymentDescription` parsed, dropped |
| Webhook payload sender fields | Not parsed today (`paystackEvent`); C1 parses if present, but webhook-only evidence is **never sufficient** — enrichment fetch (below) is authoritative | Normalized event carries no sender fields today |

**Enrichment rule (both providers):** record deposit → credit (unconfirmed)
→ asynchronous enrichment job (`classify_salary_deposit`, new job type on
the existing queue) fetches the verified transaction through existing
adapter/client verify calls and snapshots sender fields. Bounded retries
use the existing job attempt cap; exhaustion leaves the deposit in
`awaiting_confirmation` with reason `evidence_unavailable` — **never**
auto-eligible. (Paystack webhook happy-path today skips verification when
payload attribution is present; enrichment adds the verify call *after*
credit, for classification only — crediting latency/behaviour unchanged,
and a verify failure cannot un-credit a signature-valid attributed
deposit; it only withholds eligibility. Trade-off recorded in §13/D9.)

**Fingerprinting:** sender account numbers are sensitive. Store only
`HMAC-SHA256(normalized account number)` under a *dedicated* key
(proposed env `SALARY_SENDER_HMAC_KEY`, required in production like the
KYC key; separate from KYC identity key to keep blast radii apart) plus
last-4 for display. Normalization = digits only, bank-scoped (fingerprint
input includes provider+bank). Raw sender account numbers are never
persisted — matching is fingerprint equality, mirroring the KYC
fingerprint pattern.

**Evidence immutability:** once classified, the snapshot doesn't change;
corrections happen only via owner reclassification events (§3.1) with
audit rows. Provider-side re-verification during reconciliation may
*refresh* a still-`pending_evidence` snapshot only.

## 5. Distribution paths under the design

### 5.1 Automatic (webhook/reconciliation-triggered)

`ProcessSalaryDeposit` becomes two transactions (crash-safe between them):

- **Tx1 (credit, unchanged semantics):** lock deposit → `CreditDeposit`
  → provenance entry `credit_unconfirmed` (+counter) → deposit
  `processed` → enqueue `classify_salary_deposit`.
- **Classification (own tx, after enrichment fetch outside tx):** lock
  deposit + provenance counter → snapshot evidence → evaluate payroll
  rules → if eligible: set `salary_eligible`, `identified_kobo=amount`,
  provenance `reclassify_to_identified`, then **Tx2**.
- **Tx2 (distribute):** existing split execution transaction, extended:
  lock order deposit → provenance counter → collection wallet → check
  `identified_unconsumed ≥ amount_to_distribute` (for this deposit:
  `amount − consumed`) → split `Execute` → provenance
  `consume_identified` entries (split savings leg + payout legs mirror
  wallet movements) → `createPayouts` (existing reserve via
  `DebitForPayout`) → deposit `consumed_kobo` updated. Unidentified
  deposits stop after Tx1 + notification. Partial identified amounts
  (rule errors) follow today's business-error path: credit stands,
  eligibility remains unconsumed, owner notified.

### 5.2 Scheduler provenance algorithm (closes V2)

In the `run_schedule` handler transaction:

1. Lock schedule row (existing claim) → load provenance counter `FOR UPDATE`.
2. `requested = schedule.amount_kobo ?? identified_unconsumed` (fixed-amount
   schedules keep today's requested amount; whole-balance schedules now
   request only the identified bucket — never `available_balance`).
3. `available_identified = max(0, identified_unconsumed − deficit_kobo)`,
   **scoped to the schedule's payroll profile when one is selected**
   (decision 4: a profile-scoped schedule only ever sees that profile's
   deposits; unscoped sees all identified funds).
4. **Skip-and-notify is the default (decision 1).** If
   `available_identified < requested`, **no execution is created** — the
   run is skipped, a notification records the shortfall ("schedule
   skipped: ₦X confirmed salary needed, ₦Y available"), the skip is
   auditable, and `next_run_at` advances exactly as today. Unconfirmed
   funds are **never** supplemented to meet a schedule (that
   supplementation is V2).
5. **Partial execution only by explicit preference.** A schedule may set
   `allow_partial_distribution=true` (additive column on
   `salary_schedules`, default **false**; also settable as a
   profile-level default). Only then may the run execute
   `available_identified` instead of skipping, with the shortfall stated
   in the notification and the preference recorded on the execution.
   It can never be inferred.
6. Full-satisfaction runs execute split for `requested` with
   `source='scheduled'` and provenance `consume_identified` entries
   naming the exact deposits debited (FIFO within scope, §5.5).
7. Remainder of an identified deposit stays identified-unconsumed per
   deposit for future runs — deposit-level records, not just buckets,
   carry the provenance (decision 4).

### 5.3 Manual distribution (preserved, explicit)

`ExecuteManual` keeps its owner-authenticated shape (amount ≤ collection
available) and additionally locks the provenance counter and records
consumption entries. **Bucket selection (decision 2):**

- **General wallet execution** (today's request shape — amount only):
  consume **unconfirmed first, then identified**. The owner explicitly
  spending held funds is the point of manual override; identified funds
  remain available for automation. Deficit still gates: spendable =
  `unconfirmed + identified − deficit`; above that, existing
  insufficient-balance error.
- **Explicit deposit selection** (new optional additive field
  `salary_deposit_id`): consume **only that deposit's** unconsumed
  provenance, in its current bucket, up to `deposit.amount − consumed`.
  Selecting a deposit is an explicit statement about those funds; the
  system never silently substitutes other deposits' provenance.
- **Explicit salary-profile selection** (new optional additive field
  `payroll_source_id`): consume only deposits classified under that
  payroll source (FIFO within the profile), identified bucket first
  within the profile. Other employers' confirmed funds are untouchable
  by this execution (profile isolation, decision 4).

Every manual consumption writes deposit-level provenance entries
referencing the execution and the original deposits debited, so a later
classification of an underlying deposit can never resurrect spent
eligibility: reclassification moves only *unconsumed* amounts
(`identified_kobo = min(deposit.amount − consumed_kobo, …)`, counter
moves capped by current bucket balances, always via entries).

### 5.4 Reversals and failure returns

- **Incoming deposit reversal** (no such path exists today — new
  handling; decisions 6): on a confirmed provider reversal, one tx:
  lock deposit+counter → **immutable compensating financial-ledger
  posting** reversing the original credit (new
  `reversal:<deposit_id>` reference; original entries are never edited
  or deleted — the append-only ledger makes compensation the only
  honest move) → provenance `reversal_debit` entries against the
  deposit's bucket/profile: unconsumed portion debited from the bucket;
  already-consumed portion (savings moved, payouts completed — **never
  assumed recoverable**) becomes `deficit_kobo` for that
  user/profile. Wallet reversal is limited to available balance;
  remainder stays deficit. Deposit → `held_reversed`, never
  auto-distributes again. The same tx (or its immediate follow-up
  notification enqueue) **suspends affected automatic distributions**
  (that deposit's payroll profile; unscoped automation for the user
  while deficit > 0), **notifies the user**, and raises a
  **reconciliation incident** (`financial_discrepancies` kind
  `incoming_deposit_reversed` + ops alert) for manual resolution.
  Deficit clears only via future identified credits to the same profile
  or explicit owner/manual resolution entries — never by reclassification
  tricks.
- **Payout terminal failure — restore original provenance, silently
  change nothing (decision 5):** existing `ReversePayout` credit-back tx
  (in `HandleTransferEvent` fail path) gains a mirrored provenance
  `restore_*` entry that returns eligibility to the **original bucket,
  original deposit, and original payroll profile** recorded on the
  consumption entry being restored (`restore:<consumption_entry_id>`
  UNIQUE — a restore can happen at most once per consumption). The
  deposit's `consumed_kobo` decrements accordingly. Classification
  changes never rewrite past consumption/restore entries; if the owner
  reclassified the deposit in the meantime, restoration still lands in
  the bucket recorded at consumption time and an auditable
  classification-conflict event is raised for owner resolution — funds
  are never silently re-bucketed. **Retry re-reserve**
  (`RetryPayout` → `DebitForPayout`) re-consumes from that same restored
  original provenance in its existing transaction — never from another
  deposit's or employer's funds. Savings legs are internal transfers —
  no failure return path exists or is added.
- **Ambiguous payout outcomes** (existing intent `unknown`): eligibility
  stays consumed/reserved until intent terminal — required by design
  ("reserved funds are never re-spendable").

### 5.5 Deposit-level provenance & reconciliation (decision 4)

Buckets alone are not the record — **deposits are**. Every provenance
movement is an append-only entry naming its deposit (and, where
classified, its payroll profile):

- **Allocation** — at classification, the deposit's identified amount
  (`identified_kobo`) is recorded on the deposit and via
  `reclassify_to_identified` entry (`payroll_source_id` set).
- **Reservation** — at execution, consumption entries debit the exact
  deposits debited (FIFO within scope) and increment each deposit's
  `consumed_kobo`; the payout-reserve leg (`DebitForPayout`) and the
  provenance reservation are in the same tx, so reserved funds are
  visibly consumed-but-not-settled until intent terminal.
- **Consumption** — terminal success leaves entries as-is (permanent).
- **Restoration** — payout failure writes `restore_*` entries mirroring
  the original consumption entries (same deposit/profile/bucket).
- **Reversal** — `reversal_debit` entries (+ deficit) as in §5.4.

**Aggregate counters reconcile with underlying records — by
construction and by audit.** `user_provenance_balances` is a locked
*cache* of `provenance_entries` sums per bucket; a provenance
reconciliation (new periodic check alongside ledger reconciliation)
recomputes per-user and per-deposit sums from entries and asserts:
counter ≡ entry sums; per-deposit `consumed_kobo` ≡ entry sums for that
deposit; `identified+unconfirmed−deficit ≡ collection available +
payable-reserved` projection. Drift ⇒ discrepancy incident + automatic
distributions for that user **suspend fail-closed** until resolved
(never silently "fixed" by adjusting counters). **Employer/profile
isolation:** entries and deposits carry `payroll_source_id`; profile-
scoped scheduler/manual executions (§5.2/§5.3) may only debit deposits
of that profile; the reconciliation checks isolation per profile as
well as per user.

### 5.6 Lock-ordering review (decision 7)

Canonical order for every new/changed financial path in 10C:

1. `salary_deposits` rows (ascending id when >1)
2. `user_provenance_balances` row (one per user)
3. collection `wallets` row
4. `split_executions` / `split_allocations`
5. `payouts` / `payment_intents` (**new rows** in distribution paths)
6. `payroll_sources` / `beneficiaries` (reads; row locks only if mutated)
7. notification/outbox inserts (no locks, always last)

Existing-path audit (locks as of Phase 9 code) and required adjustments:

| Path | Existing first locks | Order verdict / 10C adjustment |
|---|---|---|
| `ProcessSalaryDeposit` | deposit `FOR UPDATE` → collection wallet `FOR UPDATE` → split → payouts | ✅ Already canonical (1→3). Insert counter lock between deposit and wallet (step 2). No reordering of existing locks |
| `execute()` manual/scheduled | collection wallet → split exec (rules read) → `createPayouts` | ⚠️ Wallet currently first; counter (2) must precede wallet (3): lock counter **before** wallet in the extended tx. Wallet→split order preserved; no path locks split rows before wallet, so no cycle |
| Scheduler claim (`RunDue`) | schedule rows (claim) → enqueue job | ✅ Unaffected: claim tx ends before handler tx begins; handler then follows manual-path order (counter→wallet). Schedule row is never held across the handler tx |
| `HandleTransferEvent` fail/reverse (payout side) | intent `FOR UPDATE` (5) → collection wallet `FOR UPDATE` (3) | ⚠️ Existing order is 5→3, *inverse* of canonical 2→3→5 — but this path never locks the counter *before* the intent today, and distribution paths (counter-first) only **insert** new intent/payout rows (no lock conflict with existing intent rows). Adding counter lock after intent (5→2→3) therefore cannot cycle with distribution paths (2→3→5-insert): the only shared locked resources are counter (2) and wallet (3), always taken in 2→3 relative order in *both* paths. Provenance restore in this path locks counter after intent — documented exception, safe by the insert-only argument; `RetryTx` (below) is the backstop |
| `RetryPayout` | payout `FOR UPDATE` → wallet projection update | Same argument as transfer-event path: payout row (5) → counter (2) → wallet (3); distribution paths never lock pre-existing payout rows. Safe; covered by concurrent tests R9/R16 |
| Deposit credit (`RecordDepositFrom`) | insert deposit (+unique ref) → enqueue | ✅ New counter lock (2) after insert, before wallet adjustment in `CreditDeposit` call sites that already lock wallet — order deposit-insert → counter → wallet holds |
| Classification/confirm txs (new) | deposit → counter → (wallet only if distributing) | ✅ Canonical by construction |
| Discovery reconciliation | list → verify (outside tx) → `RecordDeposit*` | ✅ Same as credit path; verify stays outside any tx |

**Deadlock backstops:** (a) every distribution/classification/manual/
scheduler-handler transaction is wrapped in the existing bounded
`RetryTx` (serialization/deadlock retry only — never around provider
calls, which stay outside txs); (b) pool statement timeouts bound lock
waits; (c) single-row counter per user means cross-user lock cycles are
impossible (no multi-user transactions exist in any path above);
(d) R16 concurrent tests (classify ‖ manual ‖ scheduler ‖ retry ‖
failure-restore on the same user/deposit) assert completion without
deadlock and exact bucket invariants under `-race`.

**Double-spend prevention rests on:** counter `FOR UPDATE` + check-inside-
tx (bucket sufficiency re-read under lock, never from a stale snapshot),
deposit `FOR UPDATE`, UNIQUE provenance references per
(kind, deposit/execution/restore-of), existing UNIQUE deposit
`(provider, reference)` and execution-per-deposit constraints. Two
racing consumers serialize on the counter; the loser sees reduced
buckets and either distributes the true remainder or correctly reports
insufficient *eligible* funds (manual may then use its §5.3 rules —
still inside its own locked check).

## 6. API & compatibility impact

**Additive endpoints** (all owner-authenticated, owner-scoped):

| Endpoint | Purpose |
|---|---|
| `GET /v1/salary-deposits?classification_status=&limit=&offset=` | Deposit list with classification + sender snapshot (masked) — today deposits are only reachable indirectly via executions |
| `GET /v1/salary-deposits/{id}` | One deposit's evidence snapshot + provenance state |
| `POST /v1/salary-deposits/{id}/confirm-salary` `{remember_payroll_source?: bool, narration_pattern?, amount_min_kobo?, amount_max_kobo?}` | Owner confirms salary; optionally creates a payroll rule from this deposit's snapshot |
| `POST /v1/salary-deposits/{id}/confirm-non-salary` | Owner marks non-salary (bucket stays unconfirmed; never auto) |
| `GET/POST /v1/payroll-sources`, `PATCH/DELETE /v1/payroll-sources/{id}` | Manage trusted payroll sources (deactivate = soft-delete via `is_active`) |

**Existing contracts:** all current endpoints/requests/responses
unchanged in shape; responses gain additive fields only where deposits
surface (deposit objects in execution responses gain classification
fields — additive JSON). `POST /v1/splits/execute` (manual) keeps its
request shape and gains two **optional additive** fields
(`salary_deposit_id`, `payroll_source_id` — §5.3 selection semantics);
absent both, today's general-wallet semantics apply (unconfirmed-first).
Its response gains per-allocation `funding_source` + originating
deposit ids (additive). `POST/PATCH /v1/schedules` gain optional
`allow_partial_distribution` (decision 1, default false) and
`payroll_source_id` (profile scoping, §5.2) — both additive with safe
defaults. `POST /v1/splits/preview` gains an optional note field when
the previewed amount exceeds identified funds (manual preview remains
owner's choice). OpenAPI + Postman updated additively;
`TestOpenAPIMatchesRouter` extended for new routes. Notifications gain
kinds: `deposit_awaiting_confirmation`, `deposit_classified_salary`,
`schedule_skipped_insufficient_identified`, `deposit_reversed_deficit`
(existing kinds untouched).

**Behavioural deltas (the point):** unidentified deposits no longer
auto-split (V1 closed); schedules no longer spend unconfirmed balance
(V2 closed). Everything else — crediting, manual override, tier gates,
routing/failover, reconciliation crediting — is preserved.

## 7. Transaction boundaries (consolidated)

| Flow | Tx boundaries | Locks (in order) |
|---|---|---|
| Webhook ingest | Unchanged (event+job) | — |
| Deposit credit (Tx1) | `CreditDeposit` + provenance `credit_unconfirmed` + enqueue classify. Provider calls: none inside | deposit (new row) → counter → wallet |
| Enrichment | Fetch verify-response **outside** tx (job retry-bounded) | — |
| Classify (+optional distribute) | Snapshot + rule eval + reclassify entry; if eligible, distribution in **same** tx (small) or immediate Tx2 job-free call — same lock order either way | deposit → counter → wallet → split/payout |
| Owner confirm | Snapshot lock → rule insert (if remembered) → reclassify entry → optional immediate distribution (Tx2 semantics) | deposit → counter → wallet |
| Scheduler run | Claim (existing) → provenance check+consume + split exec in handler tx | schedule → counter → wallet |
| Manual execute | Existing execute tx + provenance consume entries | counter → wallet (existing order preserved inside wallet/service) |
| Payout fail/retry | Existing txs + mirrored provenance restore/re-consume entries | payout→intent (existing) → counter → wallet |
| Incoming reversal (new) | Compensating ledger posting + `reversal_debit` entries + deficit + discrepancy/notification enqueue, one tx | deposit → counter → wallet |
| Reversal | New compensating tx (§5.4) | deposit → counter → wallet |

Crash between Tx1 and classify/distribute leaves a credited
`awaiting_confirmation` deposit — safe, resumable, and re-driven by the
existing stale-job requeue pattern (classify job is idempotent:
re-running finds status already advanced and no-ops).

## 8. Historical data treatment

- **No retroactive classification.** Pre-migration deposits (including
  already-split ones) keep their history exactly as-is; classification
  columns backfill to `awaiting_confirmation` with **zero** identified
  amounts — the system does not pretend past evidence it never captured.
- **Existing collection balances** backfill to the *unconfirmed* bucket
  (§2) — spendable only manually or after owner confirms the underlying
  deposit(s). Nothing auto-redistributes on upgrade day (requirement 8).
- **Already-consumed funds** (past savings/payouts) are untouched;
  `consumed_kobo` backfills to 0 and provenance entries start at
  migration time — bucket invariant is *forward-looking* from the
  backfill snapshot (unconfirmed₀ = available balance₀), asserted by
  migration tests on seeded DBs.
- **Owner remediation path:** per-deposit confirm (new API) can promote
  specific historical deposits; their unconsumed amounts move
  unconfirmed→identified via entries. Bulk-confirm is explicitly out of
  v1 scope (decision D8).
- **Existing schedules** keep firing but will skip-with-notification
  until identified funds exist (§5.2) — announced via notification, not
  silent failure.

## 9. Safe rollout and rollback

**Rollout (forward-only, three stages):**

1. **Shadow capture** — deploy C1+C2 (evidence snapshots, classification
   computed and stored, distribution still legacy-auto). Duration:
   until every active depositor has ≥1 classified deposit or a fixed
   soak window; purpose is evidence-quality measurement (sender-field
   hit rates per provider — answers S1/S4 with data, B1 permitting).
   *This stage is a rollout step, not the final state* (requirement 9).
2. **Enforcement (the safe default)** — flip `SALARY_IDENTIFICATION_ENFORCED`
   (server-side config, default **on** once stage 2 ships = the
   deployment default): C3–C5 live; unidentified deposits hold; existing
   users notified to confirm employers; schedules become provenance-capped.
3. **Steady state** — payroll rules accumulate via confirmations;
   shadow metrics retained as dashboards/alerts (evidence-missing rate).

**Rollback (requirement 9 — suspend, never indiscriminate):**

- Primary rollback lever: `AUTO_DISTRIBUTION_SUSPENDED=true` — automatic
  and scheduled distributions halt globally; deposits keep crediting and
  classifying; owners can still confirm and manually distribute. This is
  the safe rollback at every stage.
- Binary rollback to a pre-10B build would silently restore V1/V2
  behaviour and is **prohibited** without explicit owner risk acceptance
  recorded in the incident log. Schema is additive: a suspended-gate
  binary and a rolled-back binary are distinguishable by the flag, and
  the flag's absence in old binaries must be treated as *suspended*, not
  legacy-auto, i.e. forward-fix is the default path.
- Data rollback: none needed (additive columns; provenance entries are
  append-only audit). Disabling enforcement (stage 2 → shadow) is the
  maximum permitted regression and requires owner sign-off, with V1/V2
  re-opened as release blockers in the tracker.

## 10. Regression test plan (for Phase 10C)

New suite (fake providers, isolated DB; names indicate intent):

| # | Test | Asserts |
|---|---|---|
| R1 | `TestSalaryId_FriendTransferHeld` | Audit A replay: friend ₦500k credits collection, **0** allocations/payouts, deposit `awaiting_confirmation`, notification enqueued, ledger balanced |
| R2 | `TestSalaryId_EmployerConfirmedRuleAutoSplits` | Owner-confirmed payroll rule (fingerprint+narration pattern): employer's ₦500k → eligible → splits exactly as today (savings+payout amounts equal legacy expectations) |
| R3 | `TestSalaryId_TrustedAccountWrongPurposeHeld` | Same employer account, narration "Reimbursement #9" not matching salary pattern → held; owner confirms non-salary → stays unconfirmed; manual execute can still spend it (recorded) |
| R4 | `TestSalaryId_AmountAndDateNeverDecideAlone` | Identical amount + payday-timed arrival from untrusted sender → held; trusted sender with variable amount (partial ₦312,400) + matching narration pattern → eligible |
| R5 | `TestSalaryId_MissingEvidenceHeld` | Verify returns 404/timeout/empty sender fields (fake knobs) → enrichment exhausts → `awaiting_confirmation` with `evidence_unavailable`, never eligible, credit intact |
| R6 | `TestSalaryId_MultipleEmployers` | Two confirmed payroll rules; both employers' deposits eligible independently; third unknown sender held |
| R7 | `TestSalaryId_SchedulerProvenance` | Audit C replay post-fix: schedule with only unconfirmed balance → skipped+notified, 0 executions; after confirming ₦500k, schedule executes capped at identified, remainder unconfirmed untouched |
| R8 | `TestSalaryId_ManualConsumesUnconfirmedFirst` | Manual execute records bucket sources; subsequent classification of same deposit cannot resurrect spent eligibility (counter invariant holds) |
| R9 | `TestSalaryId_ConcurrentClassifyAndConsume` | Racing classify+manual+schedule on same deposit/user: exactly-once consumption, counters never negative, ledger balanced (run under `-race`) |
| R10 | `TestSalaryId_PayoutFailureRestoresEligibility` | Terminal payout failure → `restore_identified` entry; retry re-consumes once; double-restore impossible (idempotent references) |
| R11 | `TestSalaryId_IncomingReversalDeficit` | Reversal after partial distribution → deficit recorded, auto/scheduled blocked until covered; reversal before distribution → clean debit, deposit `held_reversed` |
| R12 | `TestSalaryId_HistoricalBackfill` | Seeded pre-00013 DB (balances, processed deposits) → migrate → balances unconfirmed-only, no executions created, owners can confirm one historical deposit moving exactly its unconsumed amount |
| R13 | `TestSalaryId_DuplicateWebhookStillOnce` | Duplicate/replayed webhook + reconciliation race → one credit, one provenance credit, classification idempotent |
| R14 | Legacy suites unchanged | Full existing suite green with enforcement **on** except explicitly-updated expectations (auto-split-on-any-deposit tests migrated to confirmed-rule fixtures); with flag suspended (§9) suite green in held mode except auto-split expectations |
| R15 | `TestOpenAPIMatchesRouter` + Postman | New endpoints documented; migration up/down on empty + seeded DBs (`tests/migrations` patterns) |
| R16 | `TestSalaryId_ConcurrentLockOrder` (decision 7) | Classify ‖ manual ‖ scheduler ‖ payout-retry ‖ failure-restore racing on same user/deposit under `-race`: no deadlocks (bounded wait), no double-spend, counters reconcile at end |
| R17 | `TestSalaryId_SchedulerSkipAndPartialPreference` (decision 1) | identified < requested, `allow_partial_distribution=false` → **zero executions**, skip notification, schedule advanced; same setup with preference=true → exactly identified amount executed, shortfall notified; unconfirmed never supplemented in either case |
| R18 | `TestSalaryId_ManualSelections` (decision 2) | General manual consumes unconfirmed-first; `salary_deposit_id`-selected manual consumes only that deposit (insufficient-inside-deposit rejects despite other buckets); `payroll_source_id`-selected manual cannot touch another employer's identified funds |
| R19 | `TestSalaryId_EmployerIsolation` (decision 4) | Two employers confirmed; profile-A schedule/manual-profile execution debits only A deposits; B's identified bucket untouched; provenance reconciliation per profile passes |
| R20 | `TestSalaryId_RestoreOriginalProvenance` (decision 5) | Payout terminal failure restores eligibility to original deposit/profile/bucket (entry-linked, once); retry re-reserves from that original provenance even after a rule change elsewhere; duplicate restore delivery is a no-op |
| R21 | `TestSalaryId_ReversalDeficitAndSuspension` (decision 6) | Reversal before distribution → clean compensating entries, deposit `held_reversed`; reversal after partial distribution → deficit recorded, affected profile's auto/scheduled distribution suspended, user notified, discrepancy incident raised, completed payout **not** assumed recovered; new identified credit to same profile covers deficit exactly once |
| R22 | `TestSalaryId_CounterReconciliationDrift` (decision 4) | Tampered counter (test-only manipulation) → reconciliation detects drift, suspends that user's automation fail-closed, raises incident; counters are never silently repaired |
| R23 | `TestSalaryId_TierAPurposeRequired` (decision 3) | Trusted sender + matching amount + matching narration **from webhook payload only** (no verified-record purpose) → held; same deposit with verified-record purpose matching owner's pattern → eligible; trusted sender, empty purpose field → held until Route-B confirmation |

Also: load sanity (classification adds one verify call per deposit —
assert webhook ack latency unchanged since credit path does no provider
call), and notification-content assertions (no sender account numbers
beyond last-4 in any notification/log).

## 11. Exact files requiring modification (10C implementation list)

| File | Change |
|---|---|
| `migrations/00013_salary_identification.sql` (new) + `migrations/embed.go` (no change needed if globbed — verify) | §2 schema + backfill |
| `internal/payment/gateway/models.go` | `DepositRecord`: +`SenderBank`, `SenderBankAccountNumber`, `Narration` |
| `internal/payment/paystack/adapter.go` (+ `client.go` verify only) | Populate new fields in `toDepositRecord` |
| `internal/payment/monnify/adapter.go` (+ `client.go` if needed) | Map `customer.name`, `paymentDescription`, explore `accountDetails` for sender account (S4) |
| `internal/webhook/service.go` | `paystackEvent.Authorization` +sender fields; pass evidence-SNAPSHOT into `RecordDeposit` |
| `internal/webhook/monnify.go` | Pass normalized sender evidence (as available) into `RecordDepositFrom` |
| `internal/payout/models.go`, `repository.go` | Deposit fields/classification queries; provenance + payroll-source repositories (repo methods) |
| `internal/payout/service.go` | `RecordDepositFrom` evidence param; `ProcessSalaryDeposit` split into credit/classify/distribute (§5.1); `createPayouts` unchanged except provenance consume hook; payout fail/retry restore hooks (§5.4) |
| `internal/payout/deposit_reconcile.go` | Both reconcile paths pass evidence snapshots; classification enqueue identical to webhook path |
| `internal/salaryid/` (**new package**: `service.go`, `repository.go`, `handler.go`, `classify.go`, `provenance.go`) | Rules evaluation, fingerprinting, counters/entries, confirmation endpoints, payroll-source CRUD |
| `internal/split/execution.go` | `ExecuteInput` gains optional provenance context (source bucket + deposit link already present); engine math untouched |
| `internal/scheduler/service.go` + `models.go`/`handler.go` | Claim path unchanged; schedule model/API gain `allow_partial_distribution` + `payroll_source_id` (additive, §5.2/§6) |
| `internal/app/app.go` | Wire `salaryid` service/handlers + `classify_salary_deposit` job + scheduler-handler provenance cap & skip semantics (§5.2); manual-handler selection fields pass-through (§5.3) |
| `internal/config/config.go` + `.env.example` | `SALARY_SENDER_HMAC_KEY` (required non-empty in production), `SALARY_IDENTIFICATION_ENFORCED` (default on at enforcement stage), `AUTO_DISTRIBUTION_SUSPENDED` (default false) |
| `internal/notification/` | Two new notification kinds (held / classified) |
| `internal/worker/` | None expected (new job type registers via existing `Register`) |
| `docs/openapi.yaml`, `postman/*` | Additive endpoints/fields (§6) |
| `tests/salaryid_*_test.go` (new) + affected existing suites | R1–R23; auto-split fixtures updated to confirmed-rule setup where enforcement is on |
| `docs/*` (README workflows, ARCHITECTURE diagrams 3–4, SECURITY_AND_FINANCIAL_SAFETY, runbooks) | Post-implementation doc updates in 10C |

## 12. Blockers: B1–B15 preserved; V1/V2 added as release blockers

All fifteen Phase 9 blockers stand unchanged (register in
`KNOWN_ISSUES_AND_BLOCKERS.md` addendum): B1 Monnify simulator 403,
B2 salary-deposit acceptance, B3 disbursement approval, B4 payout/MFA
acceptance, B5 external webhook delivery, B6 failover/failback
acceptance, B7 NIN sandbox acceptance, B8 Brevo delivery, B9 breaker-
fallback verification, B10 full-history secret audit, B11 real
`pg_dump` restoration, B12 GitHub Actions execution, B13 repository
publication, B14 public deployment, B15 demo recording.

**Added release blockers (this design exists to close them; they stay
open until 10C ships and R1–R23 pass):**

- **V1** — Indiscriminate automatic distribution of non-salary
  dedicated-account credits (Audit A). *Release blocker.*
- **V2** — Provenance-blind scheduled distribution consuming
  unconfirmed balances (Audit C). *Release blocker.*

Design dependencies on blockers: B1/B2 gate S1/S4 evidence-quality
answers (sender-field reliability in sandbox) needed to finalize
Tier-A purpose-evidence defaults in stage 1→2; B5 gates live-webhook
classification behaviour at scale. Neither blocks building C1–C5 behind
the suspension flag.

## 13. Design decisions D1–D9 — recommendations, trade-offs, implementation impact

Status after Phase 10B final refinement: **D1, D2, D3, D4 (policy),
D5, D7 are decided** by the refinement instructions and folded into
§§3–5 above. **D6, D8, D9** carry recommendations with the stated
trade-offs for owner confirmation at 10C kickoff. Nothing below is
optional polish — each row names exactly what changes if the owner
chooses differently.

### D1 — Scheduler shortfall behaviour — DECIDED (skip-and-notify; partial only by preference)

- **Recommendation (adopted §5.2):** if identified funds cannot satisfy
  the scheduled amount, create **no execution**, notify, advance the
  schedule. Partial execution only when the schedule/profile explicitly
  sets `allow_partial_distribution=true`. Unconfirmed funds are never
  supplemented.
- **Trade-offs:** skip strands partial salaries until confirmation (safe,
  may surprise users expecting "distribute whatever arrived"); partial
  mode distributes a slice that may not match rules' fixed legs
  (business-error path handles it, funds remain).
- **Implementation impact if reversed:** scheduler handler would execute
  `min(requested, available)` unconditionally — removes the
  `allow_partial_distribution` column/field, the skip-notification kind,
  and R17's skip assertions; reopens the "silent partial spend" half of
  V2. Files: `migrations/00013` (drop column), `internal/scheduler/*`,
  `internal/app/app.go` handler, OpenAPI schedule schema, R17.

### D2 — Manual consumption bucket order — DECIDED (unconfirmed-first general; selections honoured)

- **Recommendation (adopted §5.3):** general manual execution spends
  unconfirmed first; explicit `salary_deposit_id` / `payroll_source_id`
  selection restricts consumption to that deposit/profile.
- **Trade-offs:** unconfirmed-first preserves automation fuel but a user
  manually spending held money may intend to spend salary first (hence
  selection fields); identified-first would let manual override quietly
  burn confirmed salary earmarked for automation.
- **Implementation impact if reversed (identified-first):** only the
  manual handler's bucket-ordering + R18 expectations change; selection
  fields and provenance entries unchanged. Files:
  `internal/payout/service.go` (`execute`), `internal/salaryid`
  provenance service, R8/R18.

### D3 — Corroboration minimum for auto-eligibility — DECIDED (Tier-A authenticated purpose evidence, or Route-B confirmation)

- **Recommendation (adopted §3.2):** trusted-source fingerprint +
  provider-attested purpose field matching the owner-registered pattern,
  both from the verified record; amount/date are advisory only. Anything
  less → `awaiting_confirmation` (fail closed).
- **Trade-offs:** strongest available semantics without provider-side
  payroll registries; cost is more held deposits (Route-B confirmations)
  especially where Monnify purpose fields are absent (S4) and one extra
  verify call per deposit (D9). Weaker either/or corroboration (the
  first-draft model) was rejected: trusted-account + matching amount is
  exactly the friend-transfer shape at a different account.
- **Implementation impact if relaxed:** §3.2 rules engine widens
  (amount-range becomes qualifying) — files `internal/salaryid/classify.go`,
  payroll-source schema semantics, R4/R23 inverted. Not recommended.

### D4 — Narration pattern syntax — DECIDED (owner-registered substring in verified record)

- **Recommendation (adopted §3.2):** case-insensitive substring match
  against the verified record's narration/paymentDescription, pattern
  registered by the owner per payroll source. No regex in v1.
- **Trade-offs:** substring is predictable and ReDoS-free but coarse
  (an employer's "Salary advance" reimbursement contains "salary");
  mitigated by owner-chosen distinctive tokens (e.g. payroll reference
  prefixes) and Route-B fallback. Regex/exact match can be added later
  additively per-source without schema change (new `pattern_kind`).
- **Implementation impact:** pattern stored as plain text column;
  matching in `classify.go` is `strings.Contains(upper(narration),
  upper(pattern))` on the *verified-record* field only. Files:
  migration 00013, `internal/salaryid/classify.go`, payroll-source API.

### D5 — Sender fingerprint key management — DECIDED (dedicated key)

- **Recommendation (adopted §4):** new env `SALARY_SENDER_HMAC_KEY`
  (production-required, validated like the KYC key), independent of
  `KYC_IDENTITY_HMAC_KEY`. Fingerprint input = provider + bank +
  digits-only account number.
- **Trade-offs:** one more secret to generate/rotate/store; deriving from
  the KYC key would couple two blast radii (a KYC-key rotation would
  silently invalidate every payroll-source match).
- **Implementation impact:** `internal/config` validation +
  `.env.example` + Render blueprint env; fingerprint helper in
  `internal/salaryid`. If the owner prefers derivation, config drops one
  secret but rotation coupling must be documented in runbooks.

### D6 — Incoming-reversal provider semantics — OPEN (spike required in 10C)

- **Recommendation:** build §5.4/decision-6 handling against a
  *provider-agnostic* trigger surface — (a) signed reversal webhook
  events where providers emit them, (b) verification-state polling
  during reconciliation detecting a previously-successful deposit now
  reversed/failed where the provider exposes it — and spike actual
  Paystack/Monnify behaviour in sandbox before enabling either trigger
  (B1/B2-gated). Until a trigger is proven for a provider, reversal
  handling for that provider stays manual-incident-only (discrepancy
  raised by reconciliation mismatch), which the design already supports.
- **Trade-offs:** polling adds verify volume; webhook-only risks missing
  reversals the provider never announces. Deficit machinery (decision 6)
  is trigger-independent — entries, suspension, incidents — so the
  spike only chooses the detector, not the response.
- **Implementation impact:** `internal/webhook/*` (new event types if
  proven), `internal/payout/deposit_reconcile.go` (state-change
  detection), `internal/salaryid` reversal service (trigger-independent
  core), R21 fixtures per provider. Files are isolated behind the
  reversal-service interface precisely so the spike can land late.

### D7 — Terminal payout failure: eligibility return — DECIDED (restore original provenance)

- **Recommendation (adopted §5.4, decision 5):** terminal failure
  restores eligibility to the original deposit/profile/bucket via a
  restore entry mirroring the consumption entry (UNIQUE
  `restore:<entry_id>`); retry re-reserves from that same provenance.
  Never silently re-bucketed.
- **Trade-offs:** permanent consumption would strand restored wallet
  cash as unspendable identified funds and break the counter invariant
  against the wallet projection; restore-to-original keeps
  wallet ≡ provenance by construction.
- **Implementation impact:** hooks in existing fail path
  (`ReversePayout` tx) and `RetryPayout` reserve tx in
  `internal/payout/service.go`; provenance service restore/consume
  methods; R10/R20. If reversed (permanent consumption), those two hooks
  and R20 drop, but a new "orphaned balance" reconciliation case must be
  designed — strictly worse.

### D8 — Historical deposits: confirmation UX — OPEN (recommend per-deposit v1)

- **Recommendation:** ship per-deposit confirmation only
  (`POST /v1/salary-deposits/{id}/confirm-salary`, §6) in 10C v1;
  bulk-by-sender ("confirm all deposits from ACCOUNT ••••1234") as
  a fast follow. Rationale: bulk confirm is one click away from
  retroactively blessing unrelated transfers (the exact V1 shape) and
  complicates the audit trail (one owner act, N deposit events — still
  needs per-deposit entries anyway).
- **Trade-offs:** long-tenure users with years of held history face many
  confirms; mitigated because confirming the first deposit can register
  the payroll rule, after which *future* deposits classify routinely —
  history remains a manual backlog by design (requirement 8).
- **Implementation impact:** per-deposit-only = endpoints as §6.
  Bulk adds one endpoint (`POST /v1/salary-deposits/bulk-confirm` by
  fingerprint+date-range), its own idempotency/audit semantics, and R-test
  for partial-failure atomicity (per-deposit txs, no mega-tx). Files:
  `internal/salaryid/handler.go`, OpenAPI/Postman.

### D9 — Enrichment verify volume — OPEN (recommend verify-at-classification for every deposit)

- **Recommendation:** one verify fetch per deposit at classification
  time (outside tx), regardless of webhook payload completeness.
  Rationale: Tier-A evidence must come from the verified record
  (decision 3) — webhook-carried sender fields, even if present, are
  not the authoritative source this design rests on; uniformity also
  keeps Paystack/Monnify paths symmetric and auditable.
- **Trade-offs:** +1 provider read per deposit (rate-limit/cost at
  volume; mitigated by existing per-operation breakers/retries);
  skip-when-webhook-complete saves calls but creates two evidence
  classes the audit trail must distinguish forever.
- **Implementation impact:** enrichment job always calls
  `VerifyTransaction`; classification tx consumes its result. If the
  owner prefers skip-when-present: webhook structs must parse sender
  fields (C1 expands), snapshot gains `evidence_source` provenance
  values, and R23 gains a webhook-only-evidence case — more code, not
  less, for modest savings. Files: `internal/webhook/*`,
  `internal/salaryid/classify.go`, R5/R23.

## 14. Compliance & stopping point

Design-only phase: **no application code changed** (this document plus a
blocker-register addendum are the only writes), no migrations applied,
active database untouched, no provider calls, no config changes, no Git
mutations. Automatic failover remains disabled; MFA remains enabled;
B1–B15 preserved with V1/V2 added as release blockers.

**Stopping here for final design approval before Phase 10C.** Phase 10B
final refinement has decided D1 (skip-and-notify, partial only by
preference), D2 (unconfirmed-first general manual; explicit selections
honoured), D3 (Tier-A authenticated purpose evidence or deposit-specific
owner confirmation; fail closed), D4 (owner-registered substring pattern
on the verified record), D5 (dedicated sender HMAC key), and D7 (restore
original provenance). Still needing owner confirmation at 10C kickoff:
**D6** reversal-detector spike approach, **D8** historical-confirmation
UX (per-deposit v1 recommended), **D9** verify-per-deposit volume
(recommended). With those confirmed, 10C can implement C1–C5 against the
R1–R23 test plan.
