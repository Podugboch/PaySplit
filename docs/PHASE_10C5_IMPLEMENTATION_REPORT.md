# Phase 10C.5 Implementation Report — API & Operational Integration

Date: 2026-12-07. Checkpoint: `~/paysplit-checkpoints/phase10c5-20261207/`
(restore verified, `.env` byte-identical). Baseline targeted tests PASS
before changes. Active database never touched (migration 00014 applies
only via the normal runner on isolated/test databases and at future
deploy). No credentials generated or modified, no test emails sent
(log sender only), failover disabled, MFA enabled.

## Changed files

| File | Change |
|---|---|
| `migrations/00014_notification_dedupe.sql` | **New.** `notifications.dedupe_key` + partial unique index; Down drops both |
| `internal/config/config.go` | `SALARY_SENDER_HMAC_KEY_VERSION`, `SALARY_SENDER_HMAC_PREVIOUS_KEYS` (format-validated), `AUTO_DISTRIBUTION_SUSPENDED` (getBool, default false); production sender-key requirement already present |
| `.env.example` | Documents versioned sender key + rotation + suspension flag (values empty/false; **no actual credentials touched**) |
| `internal/salaryid/senderkeys.go` | **New.** `SenderKeys` (current + previous map), `ParseSenderKeys`, versioned `FingerprintCurrent` (`vN:hex`), `Matches` (current/previous/legacy-bare) |
| `internal/salaryid/service.go` | Service holds `SenderKeys`; snapshot fingerprints are versioned; `bucketAvailable` is entry-derived (10C.4 fix, unchanged); `Report.CoveredTotalKobo` added |
| `internal/salaryid/classify.go` | Snapshot uses versioned fingerprints |
| `internal/salaryid/handlers.go` | Create-source fingerprints with current key; **confirm-salary emits durable deduped notification** in the confirm tx; **AdminRoutes** (`GET /v1/admin/salary-identification/status`) |
| `internal/notification/repository.go` | `CreateDeduped` (partial-index ON CONFLICT DO NOTHING) + `GetByDedupeKey`; `dedupe_key` in columns/scan |
| `internal/notification/service.go` | `NotifyDeduped`, `EnqueuePayoutResultDeduped` |
| `internal/notification/models.go` | `Notification.DedupeKey` |
| `internal/payout/service.go` | Suspension deps field; fresh + re-drive gates check `autoSuspended` and activation drift (fresh-path balance re-read after credit); scheduled drift/suspension sentinels; held notification deduped (`held:<deposit>`) |
| `internal/payout/reversal.go` | Reversal notification deduped (`reversal:<deposit>`); `VerifyDepositReversals` periodic pass (bounded limit, verified-record detector, incident-only for fuzzy evidence) |
| `internal/app/app.go` | Wires suspension flag into payout deps; salaryid handler gets notifier; classify job runs reversal detector on the verified record; scheduler skip notification deduped per schedule+day (`schedule_skip:<id>:<date>`) and also fires for suspension/drift skips |
| `internal/app/health.go` | `salary_identification` admin-health section (suspension flag, key-configured bool, classification counts, provenance totals, drift-user count — counts only, no sender evidence); OpsSnapshot carries `ProvenanceDriftUsers` |
| `internal/opsalerts/evaluate.go` | New critical condition `provenance_drift` from snapshot drift count |
| `cmd/worker/main.go` | Deposit-reconciliation tick also runs `VerifyDepositReversals(50)` (bounded, provider-outage-safe) |
| `docs/openapi.yaml` | Admin status path; manual-selection fields documented (10C.4) |
| `postman/PaySplit.postman_collection.json` | Salary Identification: admin status request; Execute-split body carries selection placeholders |
| `render.yaml` | `SALARY_SENDER_HMAC_KEY` (generateValue, worker via fromService), version v1, `AUTO_DISTRIBUTION_SUSPENDED=false` on both services |
| `tests/salaryid_ops_test.go` | **New.** Suspension, drift gate, periodic reversal, dedupe, admin endpoint tests |
| `internal/salaryid/senderkeys_test.go` | **New.** Versioning/rotation/matching unit tests |
| `tests/phase10c1_test.go` | Subset migration excludes 00014 too; latest-version assertions updated to 14 |
| `docs/KNOWN_ISSUES_AND_BLOCKERS.md` | K7 recorded (rate-limiter flake → mandatory 10D investigation) |

## Operational controls (this stage)

- **Global suspension (`AUTO_DISTRIBUTION_SUSPENDED`):** config-sourced
  at process start on every instance, threaded into the payout service.
  Automatic (webhook/reconcile-triggered) and scheduled distributions
  hold/skip with notification; **deposit crediting and manual owner
  execution continue**. Re-drive after un-suspending: held deposits are
  `processed` + eligible, so the next process job invocation distributes
  via the re-drive branch (also triggered when confirmation enqueues it).
- **Activation-drift suspension:** automatic and scheduled paths check
  `ReconcileProvenance` balanced + coverage gap
  `(identified + unconfirmed − deficit + covered) − available_balance`
  inside the distribution tx (fresh-path balance re-read post-credit —
  a stale-struct bug found and fixed by the new tests). Drift ⇒ hold/
  skip fail-closed; manual owner execution is *not* blocked (it still
  enforces bucket sufficiency through `Consume`). Unsafe administrative
  overrides: none added — drift can only be cleared by fixing records,
  never by overriding counters in code paths.
- **Deficit integrity:** covered amounts are first-class in the coverage
  identity (`CoveredTotalKobo`), so deficit cover neither hides
  liabilities nor fakes coverage; reversal deficits remain visible in
  counters, entries, activation reports, and admin health totals.
- **Periodic reversal verification:** bounded (limit 50/pass on the
  existing deposit-reconciliation tick), sequential, provider-outage
  tolerant (skip + next pass). Exact-reversed-on-verified-record debits
  via the 10C.4 path; fuzzy/unverified → deduped incident only.
- **Notifications (durable + deduplicated):** held deposits
  (`held:<deposit>`), confirmations (`confirmed:<deposit>`),
  reversals (`reversal:<deposit>`), scheduler skips
  (`schedule_skip:<schedule>:<date>`), all via the partial-unique-index
  outbox — replays return the existing row, never a second email.
- **Admin visibility:** `GET /v1/admin/salary-identification/status`
  (activation report + totals; admin-only; no fingerprints, sender
  accounts, or credentials), `/v1/admin/health` salary section, and a
  `provenance_drift` critical ops alert driven by drift-user count.
  Readiness (`/readyz`) intentionally unchanged: suspension/drift do not
  make the process unready (crediting continues by design).

## Configuration requirements (no actual credentials changed)

- `SALARY_SENDER_HMAC_KEY` — dedicated sender-fingerprint key; generate
  locally (`openssl rand -hex 32`); **required ≥32 chars in production**
  (startup fails otherwise, mirroring the KYC key). Stored fingerprints
  are versioned (`vN:hex`); rotate by bumping
  `SALARY_SENDER_HMAC_KEY_VERSION`, setting the new key, and moving the
  old to `SALARY_SENDER_HMAC_PREVIOUS_KEYS` as `v<old>:<material>`
  (validated format; keep forever — old fingerprints keep matching).
  Backup requirement: the sender key set must be backed up with the
  database — losing it makes existing payroll-source fingerprints
  unverifiable (deposits fail closed to awaiting; no funds at risk, but
  trusted-source matching is lost until sources are recreated).
- `AUTO_DISTRIBUTION_SUSPENDED=false` — set `true` on *all* instances
  (api + worker) to suspend; it is read at startup, so toggling requires
  the normal redeploy/restart per instance (documented behaviour, no
  hot-reload claims).

## Test results (actual, 2026-12-07)

- New `TestSalaryIdOps` (5 tests): global suspension holds automatic +
  scheduled but **manual still executes** and crediting preserved; drift
  tamper suspends automatic until fixed then re-drive distributes once;
  periodic reversal verification (checked/reversed counts, wallet debited
  to available, deficit = consumed portion, second pass no-op);
  notification dedupe (3 identical enqueues → 1 row; confirm-twice → 1
  confirmation notice); admin endpoint 403 non-admin / 200 admin +
  health salary section. **PASS**, also under `-race` with engine/gate suites.
- Sender-key unit tests (versioning, legacy bare match, rotation match,
  provider isolation, empty-key fail-closed): **PASS**.
- `go test -race ./internal/salaryid/`: **PASS**.
- Real-process crash recovery: **PASS** (73.4s).
- **Full suite** `go test ./... -count=1`: **PASS** (all packages;
  tests 212.8s) after fixing two integration findings (stale-balance
  activation check; deficit-cover coverage identity). One earlier
  full-run flake in `TestPhase7DBRateLimiterSharedAcrossInstances`
  passed 3× isolated and on the final full re-run — recorded as K7 for
  mandatory Phase 10D investigation (not concealed).
- `go vet ./...` clean, `gofmt` clean, OpenAPI parity PASS (73 paths).

## Remaining risks / gaps for 10D

1. **K7 rate-limiter instability** — mandatory investigation (above).
2. **Periodic reversal coverage** is bounded to eligible deposits seen
   by the tick limit, newest first; a full-history sweep cadence for
   old eligible deposits is future work. Monnify sender-account evidence
   remains unavailable (S4/B1) — Monnify reversals rely on raw status
   only, same conservative detector.
3. **Activation report cost** is O(users × deposits) per admin/health/
   evaluator call — fine at assessment scale; index/materialisation is
   a production-scale follow-up.
4. **Suspension is startup-read config** — multi-instance toggling
   requires rolling restarts; a DB-backed control plane is out of scope.
5. **V1/V2 remain release blockers** until Phase 10D acceptance, along
   with B1–B15. Failover disabled, MFA enabled.

**Stopping after Phase 10C.5 for owner approval before Phase 10D.**
