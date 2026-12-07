# Phase 10C.1 Implementation Report — Database & Provenance Foundation

Date: 2026-12-07. Scope: **only** the additive migration and provenance
primitives from `SALARY_IDENTIFICATION_DESIGN.md` (§2 schema, §5.5
provenance model). **Not integrated into any live distribution path —
no webhook, payout, scheduler, or manual-execution code calls the new
package** (grep-verified: zero imports of `internal/salaryid` outside
the package itself and its tests). Classification/provenance enforcement
is **not activated**; behaviour of the running system is unchanged.

Protection: checkpoint `~/paysplit-checkpoints/phase10c1-20261207/`
(protected, restore verified, `.env` byte-identical by hash). Baseline
before changes: targeted suite PASS (migrations rollback, split E2E,
duplicate webhook). Active development database never touched — every
test ran on isolated embedded PostgreSQL.

## Changed files

| File | Change |
|---|---|
| `migrations/00013_salary_identification.sql` | **New.** Additive only (details below) |
| `internal/salaryid/models.go` | **New.** Classification states, buckets, entry kinds, errors, `PayrollSource`/`Entry`/`Balances`/`EvidenceSnapshot` models, sender fingerprinting (HMAC) + last-4 helpers |
| `internal/salaryid/service.go` | **New.** Transactional primitives (below), lock-ordered per design §5.6 |
| `internal/salaryid/service_test.go` | **New.** Primitive tests (credit/allocate/consume/restore, concurrency, rollback, reversal-deficit, ownership/profile isolation) |
| `tests/phase10c1_test.go` | **New.** Isolated migration 00012→00013 backfill, down-to-12, re-up test |

No existing file was modified. `migrations/embed.go` uses `*.sql` glob —
00013 is picked up automatically (verified: full suite migrates to 13).

## Migration 00013 details

**Up** (single transactional goose migration, advisory-locked by the
existing runner):

- `payroll_sources` — owner-confirmed trusted payroll sources
  (provider, sender HMAC fingerprint, bank, display name, narration
  pattern, optional advisory amount range, `is_active`); partial index
  on active (user, provider, fingerprint).
- `salary_deposits` += `classification_status` (default
  `awaiting_confirmation`; states: pending_evidence / awaiting_confirmation /
  salary_eligible / non_salary_confirmed / held_reversed), sender snapshot
  (`sender_name`, `sender_bank`, `sender_account_last4`,
  `sender_fingerprint`, `narration`), `identified_kobo`, `consumed_kobo`
  (both ≥ 0 CHECK), `classification_reason`, `classified_at`,
  `payroll_source_id` FK. Index (user, classification, created_at).
- `user_provenance_balances` — per-user counters
  (identified / unconfirmed / deficit, all ≥ 0 CHECK).
- `provenance_entries` — append-only signed-delta ledger
  (kinds: credit_unconfirmed, reclassify_to/from, consume_identified/
  unconfirmed, restore_identified/unconfirmed, reversal_debit,
  deficit_covered; buckets identified/unconfirmed/deficit; UNIQUE
  reference; indexes by user and deposit).
- `deposit_classification_events` — classification audit trail.
- `salary_schedules` += `allow_partial_distribution` (default false),
  `payroll_source_id` (profile scoping) — schema only in 10C.1.
- **Conservative backfill:** one `user_provenance_balances` row per
  collection wallet with `unconfirmed = available_balance`,
  `identified = 0`, `deficit = 0`. Historical deposits take the column
  default `awaiting_confirmation` with identified = 0. `available_balance`
  already excludes reserved payout funds (`DebitForPayout` moved them
  to reserved/payable), so completed payouts and in-flight reservations
  are never double-counted. No payroll sources are fabricated.

**Down:** drops only the new columns/tables (reverse FK-safe order);
all Phase 1–9 schema and data untouched (proven by test).

## Primitives (`internal/salaryid.Service`, caller-transaction style)

Lock order inside every primitive: deposit row(s) → provenance counter
→ caller's wallet/split locks (design §5.6). All amounts `int64` kobo,
validated positive; counters CHECK-guarded ≥ 0 in DB *and* in Go.

| Primitive | Semantics |
|---|---|
| `RecordUnconfirmedCredit` | Deposit credit lands in unconfirmed bucket; idempotent by reference (replay returns existing entry, no double count); ownership enforced |
| `RecordEvidenceSnapshot` | Stores sender name/bank/last-4/narration + HMAC fingerprint (raw account numbers never persisted); `pending_evidence → awaiting_confirmation` + audit event; refuses terminal states |
| `CreatePayrollSource` / `GetPayrollSource` | Trusted-source records; fingerprint required; ownership-scoped reads |
| `AllocateToIdentified` | Classification → `salary_eligible`: moves unconsumed amount to identified (covering pre-existing deficit first, with `deficit_covered` entries), sets deposit identified amount + payroll source, audit event; idempotent by reference |
| `MarkNonSalary` | → `non_salary_confirmed`; from eligible only pre-consumption (consumed provenance is immutable history), net amount reclassifies back via entries |
| `Consume` | **Reservation+consumption primitive**: locks candidate deposits (specific deposit / payroll profile / general FIFO scopes), then counter; bucket sufficiency re-checked under lock (identified is deficit-gated); writes one entry per deposit debited, increments deposits' `consumed_kobo`; idempotent by reference prefix |
| `RestoreConsumption` | Mirrors the original consumption entry (same deposit/bucket/profile) exactly once (`restore:<entry>` UNIQUE); decrements deposit consumed |
| `ReversalDebit` | Debits unconsumed bucket amounts; already-consumed remainder becomes `deficit_kobo` (never assumed recoverable); deposit → `held_reversed` with audit event. Financial-ledger compensating posting is the *caller's* tx job in 10C.2 — this primitive is provenance-only by design |
| `ReconcileProvenance` | Read-only: recomputes bucket sums from entries vs counters + per-deposit consumed vs entries; reports drift (fail-closed consumption is a 10C.2 wiring concern) |
| `FingerprintSenderAccount` / `AccountLast4` | Pure helpers: HMAC-SHA256(provider\|bank\|digits), digits-normalized; dedicated-key ready (`SALARY_SENDER_HMAC_KEY` config lands in 10C.2 — primitives take the key as a parameter, nothing is activated) |

**Deviations/refinements vs the 10B draft (recorded for review):**
(1) bucket CHECK gains `deficit` so deficit movements are entries, not
side-channel counter edits; (2) reclassification is entry *pairs*
(`reclassify_from_unconfirmed` − / `reclassify_to_identified` +) so bucket
sums derive counters exactly; (3) `MarkNonSalary` from eligible is
pre-consumption only; (4) `identified_kobo` is gross allocated amount —
deficit-covered portions are visible via `deficit_covered` entries and
excluded from spendable identified, which is counter-gated.

## Invariants enforced & tested

| Invariant | Enforcement | Test |
|---|---|---|
| Counters ≡ entry sums per bucket; per-deposit consumed ≡ entries | Same-tx entry+counter updates; `ReconcileProvenance` audit | Every scenario ends with reconcile-balanced assertions |
| No negative buckets; identified spendable net of deficit | DB CHECKs + under-lock Go checks | Concurrency + deficit scenarios |
| Concurrent consumers cannot overspend | Deposit+counter `FOR UPDATE` serialization, sufficiency re-read under lock | 20-way race: exactly 10×₦10k succeed, 10 insufficient (also `-race` clean) |
| Duplicate operations idempotent | UNIQUE references + replay probes under deposit lock | Credit/consume/restore replays in tests |
| Original provenance preserved on restore | Restore mirrors consumption entry (deposit/bucket/profile) | `credit_allocate_consume_restore` |
| Rollback leaves nothing | Caller-tx semantics (primitives never commit) | Explicit rollback scenario: zero counters/entries after abort |
| Reversal deficit accounting | Bucket debit + deficit remainder entries | Full-reversal scenario: ₦200k consumed of ₦500k → deficit ₦200k; next allocation covers deficit first (net identified ₦100k of ₦300k) |
| Ownership & profile isolation | Owner checks on every primitive; profile-scoped Consume debits only that profile's deposits | `ownership_and_profile_isolation` |
| Historical funds never auto-identified | Backfill: identified=0, unconfirmed=available only | `TestPhase10C1MigrationBackfillAndRollback` (seeded ₦7.77 available + ₦1 reserved → unconfirmed 777, reserved untouched, wallets unchanged through up/down/up) |
| Existing records/balances unchanged by migration | Additive schema only | Same test asserts wallet balances identical before/after up and down |

## Test results (actual, 2026-12-07)

- `go test ./internal/salaryid/ -count=1` — **PASS** (4 scenarios, incl.
  20-goroutine overspend race)
- `go test -race ./internal/salaryid/ -count=1` — **PASS**
- `go test ./tests/ -run TestPhase10C1 -count=1 -v` — **PASS**
  (v12→v13 backfill, down-to-12 object removal with data intact, re-up)
- `go vet ./internal/salaryid/ ./tests/` clean; `gofmt -l` clean on new Go files
- **Full suite** `go test ./... -count=1` — **PASS** (all packages incl.
  new `internal/salaryid`; `tests` 143.1s). Existing tests were not
  weakened or modified; `TestMigrationsRollbackAndReapply` now also
  exercises 00013's Down within its full down-to-zero/up cycle.

## Compatibility risks & remaining work

- **No live wiring (by design):** deposit crediting does not yet call
  `RecordUnconfirmedCredit`, so provenance counters stay at backfilled
  values in a running system until 10C.2. The backfill snapshot will
  drift from reality the moment post-migration credits happen without
  the primitive — 10C.2 must either wire crediting before any further
  deployment or re-baseline counters at activation (documented there).
- `salary_deposits.classification_status` defaults existing/new rows to
  `awaiting_confirmation`/`pending_evidence` semantics that no code
  reads yet — harmless, but 10C.2 must not assume the column is live.
- **D6** (reversal-detector): documentation/fixtures investigation only
  is recorded as the 10C approach; no detector implemented here (the
  `ReversalDebit` primitive is trigger-agnostic, per design).
- **D9** (bounded enrichment): not implemented in 10C.1 — only the
  snapshot-recording primitive exists; the enrichment job + Tier-A
  classification are 10C.2.
- **D8** (historical confirmation): per-deposit primitives
  (`AllocateToIdentified`/`MarkNonSalary`) exist and are the building
  blocks; the HTTP endpoints are 10C.2.
- Config (`SALARY_SENDER_HMAC_KEY`, enforcement flags) deliberately
  untouched per boundaries — fingerprinting takes the key as a parameter.
- V1/V2 remain **release blockers** until 10C.2 wires classification +
  provenance gating into distribution paths and R1–R23 pass. B1–B15
  unchanged. Failover disabled, MFA enabled — untouched.

**Stopping after Phase 10C.1 for owner approval.**
