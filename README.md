# PaySplit

**Protected salary-routing API for Nigerian income — split every incoming
salary into savings and beneficiary payouts under user-defined rules, with a
balanced double-entry ledger and deposit-level provenance underneath.**

PaySplit gives a worker one dedicated collection account. When money lands
there, PaySplit verifies it against the provider and credits the user's
collection wallet. Automatic distribution is gated on salary identification:
a deposit is distributed automatically only after the owner explicitly
confirms it as salary (Paystack and Monnify do not provide authenticated
payroll-purpose evidence today). Confirmed funds are tracked with
deposit-level provenance, so the scheduler and automatic paths can never
spend unconfirmed money. Rules then apply as configured — a fixed amount to
savings, a percentage to a beneficiary, the remainder kept as a balance —
and beneficiaries are paid out through a payment provider. Every movement
is a balanced ledger entry; every provider outcome that is not certain
stays *unknown* with funds reserved until the provider gives an
authoritative answer. Money is never submitted twice on a guess.

This is owner-authorized routing, not fully autonomous salary
identification: the confirmation step is a human decision.

> Status: backend-complete for sandbox assessment. Paystack (primary) and
> Bytid KYC are sandbox-verified; Monnify (secondary provider) is
> read-only-verified with disbursements pending Monnify approval. See
> [Known limitations](#known-limitations-and-outstanding-blockers).
>
### Live deployment (assessment)

- **Live API:** https://paysplit-api-mhxl.onrender.com
- **Health:** [`GET /healthz`](https://paysplit-api-mhxl.onrender.com/healthz) — HTTP 200 verified
- **Readiness:** [`GET /readyz`](https://paysplit-api-mhxl.onrender.com/readyz) — HTTP 200 verified (database-backed)
- **Deployment:** Render Free (single web service running the API and the
  background worker under the supervisor) with Supabase PostgreSQL — API
  and worker operational.
- **Live smoke test (all 5 passed):** registration `201`, login `200`
  (JWT issued), authenticated profile `GET /v1/users/me` `200`,
  authenticated wallets `GET /v1/wallets` `200`, unauthenticated wallets
  `401`.
- **API references:** [OpenAPI specification](docs/openapi.yaml) ·
  [Postman collection](postman/PaySplit.postman_collection.json) ·
  [Technical decisions](docs/TECHNICAL_DECISIONS.md)

> **Outstanding limitations (disclosed):** external sandbox testing is
> still incomplete — live email delivery (Brevo) and live provider
> webhook delivery have **not** been verified end-to-end against this
> deployment, and Monnify disbursements remain pending Monnify approval.
> Automatic distribution is **intentionally suspended**
> (`AUTO_DISTRIBUTION_SUSPENDED=true`) for this assessment deployment.
> Render's free tier also spins the service down when idle, so the first
> request after inactivity may incur a cold-start delay.

## 🎬 Demo Video

Watch the narrated PaySplit assessment demonstration (**duration 3:09**):

- **▶️ Download the video:** [`PaySplit-Assessment-Demo.mp4`](https://github.com/Podugboch/PaySplit/releases/download/v1.0.0-assessment/PaySplit-Assessment-Demo.mp4)
- **GitHub Release:** [v1.0.0-assessment — PaySplit — Talent Nation Backend Engineering Assessment](https://github.com/Podugboch/PaySplit/releases/tag/v1.0.0-assessment)

The video is published as a release asset (not committed to git history)
and walks through the live deployment linked above.

## Contents

- [The problem](#the-problem) · [The solution](#the-solution) ·
  [Core features](#core-features) · [Technology stack](#technology-stack) ·
  [Architecture overview](#architecture-overview) ·
  [Project structure](#project-structure)
- [Prerequisites](#prerequisites) · [Local installation](#local-installation) ·
  [Environment configuration](#environment-configuration) ·
  [Startup commands](#startup-commands)
- [How the workflows fit together](#how-the-workflows-fit-together) ·
  [Testing](#testing) · [API documentation](#api-documentation) ·
  [Deployment](#deployment) · [Security considerations](#security-considerations)
- [Known limitations and outstanding blockers](#known-limitations-and-outstanding-blockers) ·
  [Documentation index](#documentation-index) · [License](#license)

## Quickstart (local, no provider keys needed)

```sh
git clone https://github.com/Podugboch/PaySplit.git paysplit && cd paysplit
cp .env.example .env   # then fill in the secret values — see Local installation
docker compose up --build
curl http://127.0.0.1:8080/healthz   # liveness; /readyz also checks the database
```

That boots PostgreSQL 16, Mailpit (UI on `:8025`), the API on `:8080`, and
the background worker. The full test suite likewise needs **no keys and
makes no external calls** (embedded PostgreSQL + fake providers):
`go test ./... -count=1`. Native (non-Docker) setup is
[Option B](#option-b--native-go-with-your-own-postgresql) below.

## The problem

Salaried workers in Nigeria typically receive income into a general bank
account and must manually move money to savings and family obligations every
pay cycle — easy to forget, hard to audit, and immediately exposed to
spending. Existing apps either ask users to hand over debit authority over
their bank account (which PaySplit refuses to do) or offer no programmable,
auditable splitting.

## The solution

- **Dedicated collection account** per user at the payment provider
  (Paystack dedicated NUBAN by default; Monnify reserved account as
  secondary). Salary is *received*, never pulled — PaySplit has no
  external-account debit capability.
- **Declarative split rules** — fixed-amount and percentage (basis-point)
  allocations to savings or beneficiaries, with preview and strict total
  validation, executed automatically on deposit or on demand.
- **Double-entry ledger** — integer-kobo accounting, append-only entries,
  balance reconciliation, statements and per-entry receipts.
- **Identity-bound KYC** — Bytid BVN/NIN verification where the
  *authoritative* provider record must match the registered profile, and
  tier ≥ 2 requires liveness-backed face-match evidence bound to the
  account owner. Demographic-only verification grants no money privileges.
- **Safe provider routing** — Paystack primary, Monnify secondary.
  Automatic cross-provider failover happens **only** on a proven
  pre-submission rejection; ambiguous, MFA-pending, processing, reversed,
  or contradictory outcomes never resubmit automatically. Automatic
  failover is **disabled by default**.
- **Durable async processing** — PostgreSQL-backed job queue with leases,
  heartbeats, fencing, dead-letter replay; webhook events are stored and
  processed by workers, so API/worker crashes lose no money movement.

## Core features

| Area | What it does |
|---|---|
| Auth | Register/login, bcrypt passwords, short-lived JWT access tokens, rotating single-use refresh tokens, password reset, email verification (Log/SMTP/Resend senders) |
| KYC | Bytid BVN/NIN, demographic matching, HMAC identity fingerprints (one identity per account), hosted liveness sessions (owner-bound, single-use), face matching, tiered limits (Tiers 0–3) |
| Wallets | Collection + savings wallets backed by the ledger; balances, history, statements, receipts |
| Beneficiaries | CRUD with ownership enforcement, provider bank-account resolution, per-provider verified bank mappings, duplicate protection |
| Salary | Dedicated-account provisioning, verified deposits, discovery reconciliation, deposit classification + owner confirmation, provenance accounting, split execution (fixed/percentage/combined/savings), schedules with identified-funds caps, manual deposit/profile selection, reversal detection with deficits, global distribution suspension |
| Payouts | Canonical payment intents + attempts, idempotency, evidence-gated routing (Phase 6), funding freshness/reservations, admin controls |
| Providers | Provider-neutral gateway; Paystack adapter (primary), Monnify adapter (secondary, MFA-aware); per-operation circuit breakers shared via PostgreSQL |
| Ops | Admin health snapshot, durable deduplicated alerts, structured logs with request IDs, readiness/liveness probes |

## Technology stack

| Layer | Choice |
|---|---|
| Language | Go 1.26 |
| HTTP router | `go-chi/chi/v5` (see `docs/TECHNICAL_DECISIONS.md` for why chi, not Gin) |
| Database | PostgreSQL 16 (local, Compose, Render, or Supabase-hosted — driver is plain `pgx`) |
| DB driver / migrations | `jackc/pgx/v5`, `pressly/goose/v3` (embedded SQL migrations, 00001–00016) |
| Auth | JWT (`golang-jwt/jwt/v5`) + opaque rotating refresh tokens |
| KYC provider | Bytid (sandbox `uvk_test_…` keys; live `uvk_live_…`) |
| Payment providers | Paystack (primary/default), Monnify (secondary) |
| Email | Log sender (dev), SMTP (incl. Mailpit locally; Brevo relay-compatible, untested live), Resend API |
| Async | PostgreSQL-backed queue in the same database — no Redis |
| Containers / hosting | Multi-stage Dockerfile (distroless), Docker Compose, Render blueprint (`render.yaml`, proposed — not deployed) |
| CI | GitHub Actions: fmt/vet/build/test (embedded PG), race subsets, gitleaks, govulncheck |

Rationale, alternatives, and trade-offs for every choice above:
[`docs/TECHNICAL_DECISIONS.md`](docs/TECHNICAL_DECISIONS.md).

## Architecture overview

```mermaid
flowchart LR
    Client[Client / integrator] -->|HTTPS + JWT| API[PaySplit API<br/>cmd/api]
    API --> DB[(PostgreSQL<br/>ledger · jobs · intents<br/>rate limits · breakers)]
    API --> PS[Paystack]
    API --> MN[Monnify]
    API --> BY[Bytid KYC]
    API --> EM[Email: log / SMTP / Resend]
    WK[PaySplit Worker<br/>cmd/worker] --> DB
    WK --> PS
    WK --> MN
    PS -->|signed webhooks| API
    MN -->|signed webhooks| API
    BY -->|signed webhooks| API
```

Full architecture, workflows, and ten diagrams:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Security and financial-safety
model: [`docs/SECURITY_AND_FINANCIAL_SAFETY.md`](docs/SECURITY_AND_FINANCIAL_SAFETY.md).

## Project structure

```
cmd/api/            HTTP API entrypoint
cmd/worker/         Background worker (jobs, scheduler, reconciliation, alerts)
cmd/payout-audit/   Read-only payout audit utility
internal/app/       Composition root: wiring, router, routing descriptors
internal/auth/      Registration, sessions, tokens, password reset
internal/user/      Profile management
internal/audit/     Security-relevant actions recorded in an append-only table
internal/kyc/       Bytid client, verification, tiers, identity fingerprints
internal/wallet/    Wallets over the ledger
internal/ledger/    Double-entry ledger service + reconciliation
internal/beneficiary/ Beneficiaries + provider bank mappings
internal/split/     Split rules, preview, execution
internal/payout/    Salary deposits, payouts, payment intents, routing glue
internal/salaryid/  Salary identification & deposit-level provenance engine
internal/payment/   Gateway interfaces, Paystack/Monnify adapters, routing engine
  gateway/          Provider-neutral registry + resilient (breaker/retry) wrapper
  paystack/         Paystack client + adapter
  monnify/          Monnify client + adapter (MFA-aware)
  routing/          Evidence-gated provider routing engine
internal/webhook/   Webhook ingestion (Paystack, Monnify) + durable processing
internal/worker/    PostgreSQL job queue (leases, fencing, dead-letter)
internal/scheduler/ Salary schedules
internal/resilience/ Circuit breakers, retries, health, metrics
internal/opsalerts/ Durable operational alerts + evaluator
internal/middleware/ Auth, CORS, rate limiting (DB), idempotency, logging
internal/database/  Pool, migrations, transaction/retry helpers
internal/config/    Environment configuration + validation
internal/money/     Integer-kobo money arithmetic
internal/httpx/     Shared HTTP helpers (JSON responses, error envelope, body cap)
internal/logging/   Structured logging setup
internal/notification/ Email senders (log/SMTP/Resend)
internal/testsupport/ Embedded-PostgreSQL harness for tests
migrations/         Goose SQL migrations 00001–00016 (embedded)
docs/               Architecture, runbooks, and phase reports
postman/            Postman collection (+ environment template)
scripts/            Backup/restore, webhook simulator
tests/              Integration suite (embedded PostgreSQL + fake providers)
.github/workflows/  CI: fmt/vet/build/test (embedded PG), race subsets, gitleaks, govulncheck
Dockerfile          Multi-stage build (api + worker, distroless runtime)
docker-compose.yml  Local postgres + mailpit + api + worker
Makefile            build/test/race/vet/run-api/run-worker/docker-up/docker-down
render.yaml         Proposed Render blueprint (not deployed)
```

## Prerequisites

No `sudo` is needed for any path below.

- **Go ≥ 1.26** (`go version`) — for native runs and all tests.
- **PostgreSQL 16** reachable at `DATABASE_URL`, **or Docker** (for Compose).
- Optional: sandbox keys for Paystack/Bytid/Monnify to exercise real
  provider *read* flows. **The full test suite and local mock workflows
  need no keys and make no external calls.**

## Local installation

```sh
git clone https://github.com/Podugboch/PaySplit.git paysplit && cd paysplit
cp .env.example .env        # then edit values (never commit .env)
```

Generate the secrets the template leaves blank (values are yours alone —
never printed in docs, examples, or issues):

```sh
openssl rand -hex 32        # use for JWT_SECRET
openssl rand -hex 32        # use for REFRESH_TOKEN_PEPPER
openssl rand -hex 32        # use for KYC_IDENTITY_HMAC_KEY (version it: KYC_IDENTITY_HMAC_KEY_VERSION=v1)
openssl rand -hex 32        # use for SALARY_SENDER_HMAC_KEY (version it: SALARY_SENDER_HMAC_KEY_VERSION=v1)
```

`SALARY_SENDER_HMAC_KEY` fingerprints incoming sender accounts. Keep the
whole key set backed up with the database: losing it makes existing payroll
source fingerprints unverifiable (deposits fail closed to awaiting
confirmation; no funds move). Rotation: bump `..._VERSION`, set the new key,
move the old material to `SALARY_SENDER_HMAC_PREVIOUS_KEYS` as
`v<old>:<material>` and keep it so old fingerprints keep matching.

### Option A — Docker Compose (postgres + mailpit + api + worker)

```sh
docker compose up --build       # API on :8080, Mailpit UI on :8025
curl http://127.0.0.1:8080/healthz
```

Compose overrides `DATABASE_URL`/`EMAIL_PROVIDER=smtp`/`SMTP_HOST=mailpit`
for the containers; your `.env` supplies provider keys and secrets.
`GET /healthz` is a liveness probe; `GET /readyz` additionally checks the
database and is the endpoint to wait on before sending traffic.

### Option B — Native Go with your own PostgreSQL

```sh
# create the database once, e.g.:
createdb paysplit               # or use any existing empty PostgreSQL database
go run ./cmd/api                # migrations run automatically when AUTO_MIGRATE=true
go run ./cmd/worker             # second terminal
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/readyz
```

### Database setup and migrations

Migrations are embedded (`migrations/`, goose format, versions 00001–00016:
core schema → immutability → Bytid KYC → payment intents → resilience →
multi-provider → routing → mapping provenance → verification evidence →
KYC identity binding → Phase 7 distributed tables → operational alerts →
salary identification/provenance → notification dedupe → durable suspension
and reversal progress → Stage A payroll fingerprint-form sets (00016)).
With `AUTO_MIGRATE=true` (template default) the API/worker apply pending
migrations at startup under a PostgreSQL advisory lock, so several
instances can start safely. Set `AUTO_MIGRATE=false` and run the same
startup once from a trusted job if your hosting prefers explicit deploys.

## Environment configuration

Copy [`.env.example`](.env.example) — it is fully commented by section
(application, database, auth, Paystack, Bytid, Monnify, email, HTTP
security, workers, resilience, routing, KYC tier policy). Essentials:

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | `postgres://user:pass@host:5432/db?sslmode=disable` |
| `AUTO_MIGRATE` | Apply embedded migrations at startup under an advisory lock (default `true`) |
| `OPS_ALERT_WEBHOOK_URL` | Optional URL that receives a JSON POST when an operational alert first fires |
| `HTTP_ADDR` | Listen address, default `:8080` |
| `BASE_URL` | Public base URL (must be https in production) |
| `JWT_SECRET`, `REFRESH_TOKEN_PEPPER` | Auth signing/peppering — long random values |
| `KYC_IDENTITY_HMAC_KEY` + `..._VERSION` | Versioned HMAC for identity fingerprints (never commit) |
| `SALARY_SENDER_HMAC_KEY` + `..._VERSION` / `..._PREVIOUS_KEYS` | Versioned HMAC for sender-account fingerprints; previous keys keep rotated fingerprints matching |
| `AUTO_DISTRIBUTION_SUSPENDED` | Per-instance emergency hold (default false). The durable DB control (`PUT /v1/admin/salary-identification/suspension`) is authoritative across instances; crediting and manual owner execution continue while suspended |
| `PAYMENT_PROVIDER` | `paystack` (default/primary) |
| `PAYSTACK_*` | Paystack test/live keys, base URL, webhook secret, preferred bank |
| `BYTID_*` | Bytid API key (`uvk_test_…` sandbox), base URL, webhook secret |
| `MONNIFY_*` | Monnify keys/contract/source account; `MONNIFY_MFA_ENABLED=true` (default — do not disable without Monnify confirmation) |
| `ROUTING_AUTO_FAILOVER_ENABLED=false` | **Keep false** outside isolated tests |
| `EMAIL_PROVIDER` | `log` (default dev) \| `smtp` \| `resend` |
| `CORS_ALLOWED_ORIGINS` | Comma-separated exact origins; no wildcard with credentials |

Production config validation fails fast on weak/short secrets or a
non-https `BASE_URL`.

## Startup commands

```sh
go run ./cmd/api                                   # terminal 1 — HTTP API (:8080)
go run ./cmd/worker                                # terminal 2 — jobs/scheduler/reconciliation
go build -o /tmp/paysplit-api ./cmd/api            # optional binaries
go build -o /tmp/paysplit-worker ./cmd/worker
go run ./cmd/payout-audit                          # read-only audit of ambiguous historical payouts (JSON lines, never mutates)
```

The [`Makefile`](Makefile) wraps the same commands (and loads `.env` for the
`run-*` targets): `make build`, `make test`, `make race`, `make vet`,
`make run-api`, `make run-worker`, `make docker-up`, `make docker-down`.

## How the workflows fit together

**Authentication** — `POST /v1/auth/register` → (optional email verification)
→ `POST /v1/auth/login` returns a short-lived JWT access token and a
rotating refresh token (`POST /v1/auth/refresh`, single-use; replay is
rejected). Send `Authorization: Bearer <access_token>` on every protected
call. Role/tier are re-read from the database per request, so demotion or
upgrade takes effect immediately.

**KYC** — `POST /v1/kyc/bvn` (or `/nin`) verifies demographics against the
authoritative Bytid record (match required) and awards **Tier 1 only**.
Create a liveness session (`POST /v1/kyc/liveness/sessions`), complete it,
then face-match (`POST /v1/kyc/bvn/face-match` with the passed
`liveness_session_id`): BVN + face + liveness → **Tier 3**, NIN variant →
Tier 2. Collection-account provisioning and payouts require the
liveness-backed ownership evidence; demographic-only Tier 1 users can
authenticate but cannot move money. See
[`docs/KYC_SECURITY_ARCHITECTURE.md`](docs/KYC_SECURITY_ARCHITECTURE.md).

**Wallets & beneficiaries** — `GET /v1/wallets` lists collection/savings;
`POST /v1/beneficiaries` validates the bank account through the provider
and records per-provider mappings; duplicates are rejected (409).

**Salary in** — `POST /v1/payments/virtual-account` (Idempotency-Key
required) provisions your dedicated collection account. Incoming credits
arrive as provider webhooks (`POST /v1/webhooks/paystack`, `…/monnify`), are
verified server-side, attributed to the dedicated account, and credited to
the collection wallet. A reconciliation worker also discovers missed
deposits by listing provider transactions — credits only ever come from
*verified* provider evidence. Each deposit is classified and held
(`awaiting_confirmation`) until you decide: `GET /v1/salary-deposits`,
then `POST /v1/salary-deposits/{id}/confirm-salary` (or
`confirm-non-salary`). Payroll sources (`/v1/payroll-sources`) group trusted
sender identities for display and schedule scoping.

**Salary out** — `POST /v1/split-rules` defines fixed/percentage
allocations; `POST /v1/splits/preview` dry-runs amounts;
`POST /v1/splits/execute` (Idempotency-Key) distributes confirmed funds:
savings stays internal, beneficiary shares become payouts executed by the
worker through the payment-intent lifecycle. Schedules
(`POST /v1/schedules`) spend identified, unconsumed funds only and
skip-and-notify on shortfall. Optional manual selection
(`salary_deposit_id` / `payroll_source_id`) scopes an explicit execution.
Admins can hold all automatic distribution with
`PUT /v1/admin/salary-identification/suspension`.

**Providers & routing** — Paystack is primary; Monnify is secondary.
Routing checks capability, health, circuit state, funding freshness and
verified bank mapping before selecting a provider, and automatic failover
is permitted **only** after a proven pre-submission rejection
(`docs/AUTOMATIC_FAILOVER_POLICY.md`). Monnify transfers additionally
require its MFA state to be explicitly modeled — PaySplit never submits
OTPs.

Copy-paste cURL for each journey (placeholders only):
[`docs/API_CURL_EXAMPLES.md`](docs/API_CURL_EXAMPLES.md).

## Testing

```sh
go test ./... -count=1                                  # full suite (embedded PostgreSQL; no keys, no external calls)
go test -race ./... -count=1                            # full suite under the race detector (Phase 10 baseline)
go test ./tests/ -run TestPhase8Security -v             # Phase 8 security checks
PAYSplit_PROCESS_CRASH_TEST=1 go test ./tests/ -run 'TestProcessCrashRecovery|TestPhase8APIProcessKillRestart|TestPhase8DatabaseProcessInterruption' -count=1 -v
PAYSplit_LOAD_TEST=1 go test ./tests/ -run TestPhase8Load -v -count=1   # gated local load test
go vet ./... && go build ./...
```

305 test functions run against an embedded PostgreSQL and faithful fake
providers (full race suite included in Phase 10 validation). Evidence and
honest gaps:
[`docs/COMPREHENSIVE_TEST_REPORT.md`](docs/COMPREHENSIVE_TEST_REPORT.md) and
[`docs/FINANCIAL_INTEGRITY_TEST_REPORT.md`](docs/FINANCIAL_INTEGRITY_TEST_REPORT.md)
and [`docs/PERFORMANCE_TEST_REPORT.md`](docs/PERFORMANCE_TEST_REPORT.md).

## API documentation

- **OpenAPI 3.1:** [`docs/openapi.yaml`](docs/openapi.yaml) (74 paths;
  parity with the live router is test-asserted)
- **Postman:** [`postman/PaySplit.postman_collection.json`](postman/PaySplit.postman_collection.json)
  with [`postman/PaySplit.postman_environment.json`](postman/PaySplit.postman_environment.json)
  (template — fill in your own tokens locally, never commit them)
- **cURL examples:** [`docs/API_CURL_EXAMPLES.md`](docs/API_CURL_EXAMPLES.md)
- Render any OpenAPI viewer against `openapi.yaml`, or import both
  Postman files and select the environment.

Conventions: errors are `{"error":{"code":…, "message":…}}`; lists accept
bounded `?limit=&offset=`; money-moving POSTs require `Idempotency-Key`;
admin endpoints (`/v1/admin/*`) require an admin-role account; tier limits
are enforced server-side regardless of client claims.

## Deployment

Docker (multi-stage, distroless, non-root) or plain Go binaries; Compose
for local full-stack; `render.yaml` is a **proposed** Render blueprint
(free web + Postgres; worker is a separate process — on free tiers jobs
only run while a worker process is up). Steps, backups, and drills:
[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md),
[`docs/BACKUP_AND_RESTORE_GUIDE.md`](docs/BACKUP_AND_RESTORE_GUIDE.md),
[`docs/DISASTER_RECOVERY_RUNBOOK.md`](docs/DISASTER_RECOVERY_RUNBOOK.md).
**No public deployment has been made yet** — set `BASE_URL` to your real
origin before expecting provider webhooks.

## Security considerations

JWT + rotating refresh tokens; bcrypt password hashing; PostgreSQL-backed
distributed rate limiting; strict JSON decoding (mass assignment rejected);
owner-scoped queries everywhere (BOLA → 404); allow-list CORS; security
headers; 1 MiB body cap; HMAC-verified webhooks with dedupe and replay
windows; versioned HMAC identity fingerprints (raw BVN/NIN never stored or
logged); append-only ledger; fail-closed routing. Consolidated model:
[`docs/SECURITY_AND_FINANCIAL_SAFETY.md`](docs/SECURITY_AND_FINANCIAL_SAFETY.md);
audit evidence: [`docs/SECURITY_AUDIT_REPORT.md`](docs/SECURITY_AUDIT_REPORT.md).

## Known limitations and outstanding blockers

- **Salary identification is owner-confirmed, not autonomous.** Paystack and
  Monnify do not currently expose authenticated payroll-purpose evidence, so
  automatic distribution waits for the owner's explicit confirmation.
  V1/V2 are closed at the engineering level (Phase 10E, owner-approved);
  external acceptance remains open.
- **B16 (toolchain) — resolved in Stage A (prepublication):** `go.mod`,
  the Dockerfile (`golang:1.26.11-alpine`), and CI now pin Go 1.26.11
  (the first release fixing the `go1.26.0` stdlib advisories); local
  builds verify the actual toolchain via the `toolchain` directive.
- **B17 (payroll sources) — resolved in Stage A:** migration 00016
  stores every equivalent fingerprint form (current, previous-key, and
  legacy bare) per source/deposit, and creation/reactivation enforces
  transactional cross-version uniqueness under a per-user lock.
  Pre-existing duplicates (if any) are detected read-only and remediated
  by deactivating superseded rows — never by deleting or merging them
  (see `docs/PREPUBLICATION_AUDIT_REPORT.md`).
- **Monnify disbursements pending** Monnify approval; the Monnify payment
  simulator currently returns HTTP 403, so the simulated salary-deposit
  acceptance is still outstanding. Real cross-provider failover/failback
  acceptance has not been performed (failover disabled by default).
- **Email**: Log/SMTP/Resend senders implemented; no dedicated Brevo API
  sender (Brevo via SMTP relay is compatible but untested live), and no
  real email has been sent from this codebase yet.
- **Crypto-strength of liveness/face-match is provider-dependent**
  (Bytid); sandbox evidence does not prove production biometric strength.
- **Single PostgreSQL instance** is the coordination and durability
  backbone (no Redis, no HA/PITR on free tiers); backup discipline and
  restore drills matter — see runbooks.
- Provider *sandbox* deliveries may be unsigned; live webhook acceptance
  requires a public `BASE_URL`.

Requirement-by-requirement status (implemented/verified vs partial vs
externally blocked): [`docs/ASSESSMENT_REQUIREMENTS_TRACEABILITY.md`](docs/ASSESSMENT_REQUIREMENTS_TRACEABILITY.md).
Full known-issues list: [`docs/KNOWN_ISSUES_AND_BLOCKERS.md`](docs/KNOWN_ISSUES_AND_BLOCKERS.md).

## Documentation index

New engineer? Start with [`docs/DEVELOPER_ONBOARDING.md`](docs/DEVELOPER_ONBOARDING.md),
then [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

- Architecture & diagrams: `docs/ARCHITECTURE.md`
- Plain-English pseudocode of the entire implementation: `docs/PSEUDOCODE.md`
- Technical decisions (Go, chi, PostgreSQL, JWT, providers, coordination, Docker/CI/Render): `docs/TECHNICAL_DECISIONS.md`
- Security & financial safety: `docs/SECURITY_AND_FINANCIAL_SAFETY.md`
- API: `docs/openapi.yaml`, `postman/`, `docs/API_CURL_EXAMPLES.md`
- KYC depth: `docs/KYC_SECURITY_ARCHITECTURE.md`, `docs/KYC_IDENTITY_OWNERSHIP_*`, `docs/KYC_REVERIFICATION_RUNBOOK.md`
- Payments depth: `docs/PAYMENT_GATEWAY_ARCHITECTURE.md`, `docs/PAYMENT_ROUTING_ARCHITECTURE.md`, `docs/AUTOMATIC_FAILOVER_POLICY.md`, `docs/RECONCILIATION_STRATEGY.md`, `docs/WORKER_RESILIENCE.md`, `docs/WEBHOOK_RESILIENCE.md`
- Operations: `docs/DEPLOYMENT.md`, `docs/OBSERVABILITY_AND_ALERTING.md`, `docs/INCIDENT_RESPONSE_RUNBOOK.md`, `docs/FAILOVER_RECOVERY_RUNBOOK.md`
- Salary identification (Phase 10): `docs/SALARY_IDENTIFICATION_AUDIT.md`, `docs/SALARY_IDENTIFICATION_DESIGN.md`, `docs/PHASE_10C*_IMPLEMENTATION_REPORT.md`, `docs/PHASE_10D_REGRESSION_REPORT.md`, `docs/PHASE_10D1_CLOSURE_REPORT.md`, `docs/PHASE_10_ACCEPTANCE_REPORT.md`
- Phase evidence: `docs/PHASE_5_FINAL_ACCEPTANCE.md`, `docs/PHASE_6_FINAL_ACCEPTANCE.md`, `docs/PHASE_7_ACCEPTANCE_REPORT.md`, `docs/PHASE_8_ACCEPTANCE_REPORT.md`, `docs/PHASE_10E_DELIVERY_REPORT.md`, `docs/*_TEST_REPORT.md`

## Contributing

Start with [`docs/DEVELOPER_ONBOARDING.md`](docs/DEVELOPER_ONBOARDING.md)
(fresh clone → running API + worker → green suite, no sudo, no provider
keys). Before opening a change: `gofmt -l .` must be clean, and
`make vet build test` must pass — CI
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) additionally runs
race-detector subsets, gitleaks, and govulncheck. Never commit `.env` or
any secret value; provider keys are never needed for the test suite.

## License

MIT — see [`LICENSE`](LICENSE) (Copyright © 2026 Patrick Sean Odugboche).
