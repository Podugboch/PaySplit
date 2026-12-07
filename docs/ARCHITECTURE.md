# PaySplit Architecture (Consolidated)

Date: 2026-12-07. This document consolidates the phase architecture docs
(`PAYMENT_GATEWAY_ARCHITECTURE`, `PAYMENT_ROUTING_ARCHITECTURE`,
`INFRASTRUCTURE_RESILIENCE_ARCHITECTURE`, `KYC_SECURITY_ARCHITECTURE`,
etc.) into one submission-grade reference. Every diagram reflects the
implemented code paths, intent/job states, and tables as of Phase 9;
anything hypothetical is labeled **proposed**.

## 1. System context

PaySplit is a salary-routing backend for Nigerian workers. A user gets a
dedicated collection account at a payment provider; salary received there
is verified, credited to a collection wallet, and distributed by
user-defined rules (savings allocation + beneficiary payouts). Identity is
verified through Bytid (BVN/NIN + liveness + face match) with tiered
privileges. Money truth is a PostgreSQL double-entry ledger; providers are
integrations behind a gateway, never sources of truth. PaySplit never
initiates a debit against a user's external bank account — it only
receives into dedicated accounts and pays out from provider liquidity.

Actors: **end user** (via API client), **salary payer/employer** (pays into
the dedicated account — external to PaySplit), **payment providers**
(Paystack primary, Monnify secondary), **KYC provider** (Bytid), **email**
(log/SMTP/Resend), **admin/operator** (admin-role API + runbooks).

## 2. Application architecture

Two binaries share one composition root (`internal/app`):

- `cmd/api` — HTTP API (chi router), auth/rate-limit/audit middleware.
- `cmd/worker` — the same services plus the job runner, scheduler ticks,
  reconciliation loops, provider-health probes, and the ops-alert evaluator.
- `cmd/payout-audit` — read-only audit utility.

Services are plain Go structs over repositories; handlers decode strict
JSON, call services, and render `{"data":…}` / `{"error":{code,message}}`.
All state that matters lives in PostgreSQL — the API is stateless and any
number of API/worker instances can run concurrently (coordination in §13).

### Diagram 1 — Overall system architecture

```mermaid
flowchart LR
    U[User / API client] -->|JWT| API
    subgraph PS[PaySplit processes]
        API[cmd/api<br/>chi router · middleware]
        WK[cmd/worker<br/>job runner · scheduler<br/>reconciliation · alerts]
    end
    API --> DB[(PostgreSQL<br/>users · wallets · ledger<br/>jobs · intents · alerts)]
    WK --> DB
    API --> GW[Provider gateway<br/>adapters + breakers]
    WK --> GW
    GW --> PAY[Paystack primary]
    GW --> MON[Monnify secondary]
    API --> BY[Bytid KYC]
    API --> EM[Email log/SMTP/Resend]
    PAY -->|signed webhooks| API
    MON -->|signed webhooks| API
    BY -->|signed webhooks| API
```

## 3. API and worker architecture

The API mounts: unauthenticated auth routes; signature-authenticated
webhook routes; authenticated user routes (wallets, beneficiaries, KYC,
splits, payouts, schedules, payments); admin routes behind
`RequireRole("admin")` (ledger reconciliation, jobs, webhooks,
discrepancies, routing, providers, health, alerts). `/healthz` is
liveness; `/readyz` pings the database.

The worker registers job handlers in `internal/app.NewRunner`:
`process_salary_deposit`, `process_payout`, `process_webhook`,
`process_monnify_webhook`, `run_schedule`, `send_notification` — plus
periodic ticks (scheduler due-scan, reconciliation, deposit discovery,
provider health, ops-alert evaluation). Jobs are rows in PostgreSQL,
claimed with leases (§11).

## 4. Database architecture

PostgreSQL 16 via `pgx` pool (statement timeouts at the pool); goose
migrations 00001–00016 embedded and applied at startup when
`AUTO_MIGRATE=true`, serialized by an advisory lock. 43 tables group as:

- **Identity/auth:** `users`, `auth_refresh_tokens`, `auth_one_time_tokens`, `audit_logs`
- **KYC:** `kyc_verifications`, identity-fingerprint columns/tables (00010)
- **Money:** `wallets`, `ledger_accounts`, `ledger_transactions`, `ledger_entries`, `idempotency_keys`
- **Salary:** `virtual_accounts`, `salary_deposits` (unique provider+reference; classification/provenance columns 00013), `payroll_sources`, `user_provenance_balances`, `provenance_entries`, `deposit_classification_events`, `split_rules`, `split_allocations`, `split_executions`, `salary_schedules`, `beneficiaries`, `beneficiary_provider_mappings`
- **Operational controls:** `system_controls` (00015: durable global suspension row), notification dedupe key (00014)
- **Payments:** `payment_intents`, `payment_attempts`, `payment_intent_events`, `payouts`, `routing_decisions`, `provider_funding_snapshots`, `provider_funding_reservations`, `provider_routing_status`, `provider_verification_evidence`
- **Async/ops:** `jobs`, `job_events`, `webhook_events`, `notifications`, `reconciliation_runs`, `reconciliation_cursors`, `financial_discrepancies`, `discrepancy_events`, `operational_alerts`, `rate_limit_buckets`, `circuit_breaker_state`

### Diagram 9 — Database entity relationships (core subset)

```mermaid
erDiagram
    users ||--o{ wallets : owns
    users ||--o{ virtual_accounts : "collection (dedicated NUBAN/reserved)"
    users ||--o{ kyc_verifications : undergoes
    users ||--o{ beneficiaries : owns
    users ||--o{ salary_deposits : receives
    users ||--o{ split_rules : defines
    users ||--o{ salary_schedules : schedules
    wallets ||--o{ ledger_entries : "posted via"
    ledger_transactions ||--|{ ledger_entries : contains
    salary_deposits ||--o{ split_executions : "distributed by"
    split_rules ||--o{ split_allocations : produces
    split_executions ||--o{ payouts : creates
    beneficiaries ||--o{ payouts : paid_to
    payouts ||--o| payment_intents : "canonical intent"
    payment_intents ||--|{ payment_attempts : attempts
    payment_intents ||--o{ payment_intent_events : history
    virtual_accounts ||--o{ salary_deposits : credited_from
    beneficiaries ||--o{ beneficiary_provider_mappings : "per-provider banks"
    jobs }o--o| salary_deposits : processes
    jobs }o--o| payouts : processes
```

## 5. Authentication and authorization

Passwords are bcrypt-hashed. Login issues a short-lived JWT access token
(issuer/audience validated) plus an opaque refresh token stored peppered
and single-use: every refresh rotates it and replay of a spent token is
rejected. Password reset revokes sessions. Authorization is layered:
bearer authentication → ownership-scoped queries (cross-user access
returns 404, not 403, to avoid existence leaks) → `RequireRole("admin")`
for the admin group → per-request DB re-read of role/KYC tier, so stale
JWTs cannot retain revoked privilege. Strict JSON decoding rejects
unknown fields, which blocks mass-assignment of `role` (verified in
Phase 8 tests). Every authenticated request is audit-logged and passes
the PostgreSQL rate limiter.

### Diagram 2 — Authentication and KYC workflow

```mermaid
flowchart TD
    A[POST /v1/auth/register] --> B[Login: JWT access + rotating refresh]
    B --> C{KYC: POST /v1/kyc/bvn or /nin}
    C -->|authoritative Bytid record<br/>must match profile| D[Tier 1<br/>demographic only:<br/>no provisioning/payouts]
    C -->|mismatch / no record| X[Rejected 422 · tier unchanged]
    D --> E[POST /v1/kyc/liveness/sessions<br/>owner-bound session]
    E --> F[Complete liveness<br/>passed / failed / expired]
    F -->|passed| G[POST /v1/kyc/bvn/face-match<br/>with liveness_session_id]
    F -->|failed/expired| Y[Rejected · session single-use]
    G -->|face matched + liveness| H[Tier 3 via BVN<br/>Tier 2 via NIN]
    G -->|not matched| Y
    H --> I[Provisioning + payouts<br/>ownership gate satisfied]
    G -.->|selfie-only match| D2[Tier 1 ceiling<br/>liveness not_checked]
```

## 6. KYC identity ownership

Bytid returns an authoritative identity record; PaySplit awards tiers only
when that record matches the registered profile (first/last name, DOB).
Missing record data fails closed. Each verified BVN/NIN is bound to
exactly one account via a versioned HMAC-SHA256 fingerprint
(`KYC_IDENTITY_HMAC_KEY`, key-versioned with previous-key support for
rotation) — raw identifiers are masked and never stored, and a second
account racing the same identity loses atomically. Liveness sessions are
created for the authenticated owner, can be claimed once at submission,
and are consumed by exactly one face-match. Tier policy
(`tierForOutcome`): demographic BVN/NIN → Tier 1; face-match with passed
liveness → Tier 2 (NIN) or Tier 3 (BVN: Tier 2 + liveness upgrade).
Selfie-only face matches stay at Tier 1. Collection provisioning with a
BVN/NIN additionally requires the supplied identity's fingerprint to be
verifiably bound to *that* user. Deep dive:
`docs/KYC_SECURITY_ARCHITECTURE.md`.

## 7. Payment provider abstraction

Business logic depends only on `internal/payment/gateway` interfaces
(virtual accounts, banks, account resolution, beneficiary registration,
transfer initiation/verification, transaction listing/verification,
webhooks, health, capabilities). Adapters translate provider dialects
into normalized statuses and error kinds; the resilient wrapper adds
per-operation circuit breakers (PostgreSQL-shared), bounded retries for
read-only calls, metrics, and health tracking. Unrecognized provider
outcomes default to ambiguous — provider *message text* never decides
whether money may move.

## 8. Paystack and Monnify integrations

**Paystack (primary/default)** — dedicated NUBAN provisioning, bank list
and account resolution, recipient-code transfers, transaction
verification/listing, balance retrieval, HMAC-signed webhooks. Sandbox
read flows and fake-provider integration suites verify the adapter;
production keys are never used in tests.

**Monnify (secondary)** — reserved-account provisioning (identity type
BVN/NIN, fingerprint checked *before* provisioning), bank list, account
validation, disbursement wallet balance, single transfers, transaction
query, webhook verification/normalization. Monnify account authorization
(MFA/otp) is modeled explicitly: `PENDING_AUTHORIZATION` stays
*processing*, PaySplit never submits OTPs, and routing eligibility
requires `MONNIFY_MFA_ENABLED=false` (i.e., Monnify-confirmed disabled
MFA). Verified in sandbox: auth, banks, balance, one reserved account
created/read back with duplicate protection. **Not yet accepted:**
disbursements (approval pending) and the simulated salary deposit
(simulator HTTP 403). See `docs/SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md`.

## 9. Payment routing and failover

Each payout has one canonical payment intent; each submission to a
provider is an attempt. Routing describes every provider (capability,
configuration, health, breaker, funding snapshot + reservations, admin
status) and then applies evidence gates: secondary routing additionally
requires scoped, unexpired *verification evidence* for transfer
initiation in that provider's actual environment (a boolean admin flag
alone never suffices), fresh provider-verified funding above buffer+fee,
a verified beneficiary bank mapping for that provider, healthy/closed
breaker, and satisfied authorization. Decisions, attempts, and funding
reservations are persisted **before** any network call.
`ROUTING_AUTO_FAILOVER_ENABLED=false` by default.

### Diagram 5 — Payment intent lifecycle

```mermaid
stateDiagram-v2
    [*] --> created: intent persisted<br/>(tx before network)
    created --> submitted: attempt sent to provider
    submitted --> processing: provider: pending/processing
    submitted --> unknown: timeout / lost response / ambiguous
    processing --> unknown: outcome lost
    unknown --> processing: reconciliation running
    processing --> succeeded: authoritative success
    unknown --> succeeded: authoritative success (late)
    processing --> failed: authoritative terminal failure
    unknown --> failed: authoritative terminal failure
    submitted --> reversed: provider reversed
    processing --> reversed: provider reversed
    succeeded --> [*]
    failed --> [*]
    reversed --> [*]
    note right of unknown
        Funds stay reserved.
        No automatic resubmission.
        Explicit, gated retry only.
    end note
```

### Diagram 6 — Safe provider failover decision flow

```mermaid
flowchart TD
    A[Attempt outcome known] --> B{Contradictory<br/>evidence?}
    B -->|yes| NO1[No failover<br/>block + flag discrepancy]
    B -->|no| C{ClassifyOutcome}
    C -->|pre_submission_rejection<br/>incl. circuit-open| D{Failover enabled<br/>+ evidence/funding/health<br/>gates pass?}
    C -->|terminal post-submission| NO2[No failover<br/>manual retry only, gated]
    C -->|awaiting authorization| NO3[No failover<br/>stay processing]
    C -->|processing| NO4[No failover<br/>reconcile original]
    C -->|ambiguous / timeout| NO5[No failover<br/>intent unknown, reserved]
    C -->|success / reversed| NO6[No failover<br/>settle / reverse]
    D -->|yes| E[Create secondary attempt<br/>same intent idempotency]
    D -->|no| NO7[Stay on primary<br/>queue / alert]
```

(This mirrors `routing.FailoverAllowed`; the classifier keys off
documented provider codes/statuses and gateway error kinds.)

## 10. Financial ledger

`ledger_transactions` group balanced `ledger_entries` (debit/credit
pairs) across system accounts (collection, savings, provider clearing,
fees) and user wallets. Amounts are `int64` kobo end-to-end (basis-point
percentages for splits). Posting happens inside the same transaction as
the business change; entries are append-only (DB immutability triggers,
migration 00002). `ledger.Reconcile` continuously proves
Σdebits = Σcredits and wallet balances equal entry sums; drift raises
discrepancies for admin resolution. Split execution conserves value by
construction: allocations (floored bps math) + remainder ≡ deposit, and
property tests assert this.

## 11. Job queues

`jobs` is a PostgreSQL queue: workers claim rows with `FOR UPDATE SKIP
LOCKED`, a lease (`WORKER_LEASE_DURATION`) + heartbeat fencing token, and
bounded attempts with dead-lettering and admin replay
(`/v1/admin/jobs/{id}/requeue`). A job timeout
(`WORKER_JOB_TIMEOUT`) bounds each execution. Stale owners whose lease
was reclaimed cannot complete work (fencing verified by test). Webhook
jobs, salary processing, payout processing, schedules, and notifications
share this queue.

## 12. Webhook processing

### Diagram 7 — Webhook processing

```mermaid
sequenceDiagram
    participant P as Provider
    participant A as API
    participant DB as PostgreSQL
    participant W as Worker
    P->>A: POST /v1/webhooks/paystack (signed)
    A->>A: Verify HMAC signature (constant-time)
    alt invalid signature
        A-->>P: 401/400 rejected, nothing stored
    else valid
        A->>DB: INSERT webhook_events (dedupe by event id)<br/>+ enqueue process_webhook job (same tx)
        A-->>P: 200 accepted
        W->>DB: Claim job (lease)
        W->>DB: Load event; verify with provider API<br/>when attribution requires it
        W->>DB: Apply: credit deposit / settle payout<br/>(idempotent, ledger-posted)
        W->>DB: Mark event processed / job done
    end
    Note over P,W: Duplicate delivery → dedupe hit → no double credit
```

Deposits additionally pass authoritative verification and
dedicated-account attribution before crediting; card payments and
unattributed transfers are never salary. A discovery reconciler lists
provider transactions per window/account and applies the same checks,
covering missed webhooks.

### Diagram 3 — Salary collection workflow

```mermaid
flowchart TD
    U[User Tier≥2<br/>POST /v1/payments/virtual-account] -->|Idempotency-Key| PA[Provider dedicated/reserved account]
    PA --> DB1[(virtual_accounts)]
    S[Salary paid externally<br/>into dedicated account] --> WH[Webhook charge.success<br/>or discovery listing]
    WH --> V{Signature +<br/>provider verification<br/>+ account attribution}
    V -->|fail| RJ[Record only / reject<br/>no credit]
    V -->|pass| CR[INSERT salary_deposits<br/>unique provider+reference]
    CR --> Q[enqueue process_salary_deposit]
    Q --> W[Worker: credit collection wallet<br/>ledger posting]
    W --> D[enqueue / trigger distribution]
```

### Diagram 4 — Salary distribution workflow

```mermaid
flowchart TD
    D[Credited deposit] --> E[Execute split rules<br/>priority order]
    E -->|fixed kobo| F1[Allocation]
    E -->|percentage bps| F2[Allocation<br/>floored, remainder kept]
    E -->|savings| F3[Internal savings wallet credit]
    F1 --> P[Beneficiary payout rows]
    F2 --> P
    P --> I[Payment intent created<br/>decision + attempt persisted]
    I --> X[Worker submits transfer<br/>Paystack primary]
    X -->|success| S[Settle ledger]
    X -->|pre-submission rejection| R{failover gates?}
    R -->|enabled + passes| X2[Secondary attempt]
    R -->|no| RT[Retry later / manual<br/>gated by intent state]
    X -->|ambiguous| UN[Intent unknown<br/>funds reserved, reconcile]
```

## 13. Reconciliation

Three loops keep external truth and internal state convergent:
(1) **intent reconciliation** — non-terminal intents are re-verified with
their provider and advanced (or flagged contradictory); (2) **deposit
discovery** — provider transactions are listed/verified and credited
only with documented dedicated-account attribution; (3) **ledger
reconciliation** — balance/drift proof with discrepancy events. All are
cursor-based, resumable after crashes, and safe under duplicate runs.

## 14. Distributed coordination

PostgreSQL is the only coordination store (no Redis): fixed-window rate
limiting (`rate_limit_buckets`), shared circuit-breaker state
(`circuit_breaker_state` — atomic counters, CAS transitions, single
half-open probe claim; store errors degrade to local breakers rather
than wedging traffic), scheduler due-claims (`FOR UPDATE SKIP LOCKED`),
queue leases/fencing, migration advisory lock, and idempotency records.
This makes API and worker horizontally scalable across instances
without a second stateful system to secure and back up. Design record:
`docs/INFRASTRUCTURE_RESILIENCE_ARCHITECTURE.md`.

## 15. Infrastructure resilience

Pool statement timeouts; bounded transaction retry for
serialization/deadlock only (`RetryTx` — never retried around external
calls); per-job timeouts; circuit breakers + read-only retry budgets;
provider health probes with caching; graceful worker drain; bounded
request bodies and timeouts at the HTTP layer. Failure evidence:
`docs/INFRASTRUCTURE_FAILURE_TEST_REPORT.md` (including real SIGKILL
process tests).

### Diagram 8 — Worker crash recovery

```mermaid
flowchart TD
    A[Worker claims job<br/>lease + fencing token] --> B[Process payout/deposit]
    B --> C{Crash point}
    C -->|before provider submission| D[Intent: created<br/>funds reserved only]
    C -->|after submission, before<br/>response persisted| E[Intent: submitted<br/>provider may have executed]
    C -->|after outcome persisted| F[Intent advanced<br/>settlement posted in tx]
    D --> G[Lease expires → job reclaimed<br/>by restarted/new worker]
    E --> G
    G --> H{Intent state on resume}
    H -->|created| I[Safe to submit<br/>first attempt]
    H -->|submitted/processing/unknown| J[Verify with provider<br/>NEVER resubmit blindly]
    H -->|terminal| K[No-op / settle drift<br/>exactly once]
    J -->|success| L[Settle once]
    J -->|pre-submission rejection<br/>proven| M[Normal retry/failover gates]
    F --> N[Done — ledger balanced]
    L --> N
```

## 16. Observability

Structured `slog` logs with request IDs; `GET /healthz` (process) and
`GET /readyz` (DB ping); admin-only `GET /v1/admin/health` snapshot
(database/pool/migrations, queue depth, providers+breakers, intents,
webhooks, reconciliation, discrepancies, funding freshness, alerts);
durable deduplicated `operational_alerts` evaluated in the worker (DB
down, provider health, stuck intents, critical discrepancies, backlog,
dead letters, webhook/reconciliation failures, funding staleness) with
optional webhook dispatch. Detail: `docs/OBSERVABILITY_AND_ALERTING.md`.

## 17. Disaster recovery

Backups are `pg_dump` archives with SHA-256 checksums
(`scripts/backup-postgres.sh`); restore (`scripts/restore-postgres.sh`)
refuses to overwrite the primary database named in `.env` and verifies
the checksum first. RTO/RPO targets, drill cadence, and the honest
free-tier limits (no PITR/HA) are in `docs/DISASTER_RECOVERY_RUNBOOK.md`
and `docs/BACKUP_AND_RESTORE_GUIDE.md`. Isolated-restore correctness is
test-verified (logical-dump fallback on hosts without `pg_dump`).

### Diagram 10 — Proposed deployment architecture (not deployed)

```mermaid
flowchart TB
    subgraph R[Proposed: Render blueprint]
        WEB[paysplit-api web service<br/>Docker · free plan] --> PG[(Render PostgreSQL<br/>paysplit-db)]
        WKR[paysplit-worker<br/>background worker] --> PG
    end
    INET[Internet] -->|HTTPS BASE_URL| WEB
    PAY[Paystack] -->|webhooks| WEB
    MON[Monnify] -->|webhooks| WEB
    BYT[Bytid] -->|webhooks| WEB
    OPS[scripts/backup-postgres.sh] -.->|pg_dump + checksum| PG
    note1["PROPOSED ONLY — no deployment has been made.<br/>Free tiers sleep; worker must run for timely jobs."]
```

Deployment detail: `docs/DEPLOYMENT.md`, `docker-compose.yml`, `render.yaml`.

## 18. Salary identification and provenance gating (Phase 10)

Incoming credits are still discovered and verified exactly as in §12, but
credit and *distribution* are now separate decisions:

- A credited deposit is classified (`pending_evidence` →
  `awaiting_confirmation`) and held. Paystack/Monnify narration and sender
  identity are not authenticated payroll-purpose evidence, so no automatic
  path may declare a deposit salary.
- The owner confirms (`confirm-salary`) or rejects (`confirm-non-salary`)
  per deposit. Confirmation is the only route to `salary_eligible` and
  requires tier ≥ 2; it allocates provenance but never initiates payouts.
- `provenance_entries` (append-only signed deltas) and
  `user_provenance_balances` (identified / unconfirmed / deficit counters)
  mirror every collection-wallet movement. Automatic, scheduled and manual
  executions consume provenance atomically with the split and payout
  reservation; terminal failures restore it; retries re-consume once.
- Schedules spend identified, unconsumed funds only (profile-scoped when
  configured), skip-and-notify on shortfall, and never supplement with
  unconfirmed money.
- Verified reversals post a compensating ledger entry capped at available
  balance; already-externalised amounts become a visible deficit that
  suspends automatic distribution until covered by an explicitly confirmed
  deposit. Duplicate reversals are no-ops; unverified evidence only raises
  incidents.
- `system_controls` holds the durable global suspension flag (admin API
  `PUT /v1/admin/salary-identification/suspension`). Config
  `AUTO_DISTRIBUTION_SUSPENDED` remains a per-instance fallback; DB read
  errors fail closed. Crediting and manual owner execution continue.
- The worker's deposit tick also runs a bounded reversal-verification pass
  with durable last-checked timestamps (00015), so progress survives
  restarts and rotation is fair across previously checked and new
  deposits.

Deep dives: `SALARY_IDENTIFICATION_DESIGN.md`, `PHASE_10_ACCEPTANCE_REPORT.md`,
`PHASE_10D1_CLOSURE_REPORT.md`.
