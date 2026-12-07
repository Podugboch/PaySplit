# Technical Decisions and Tool Selection

Date: 2026-12-07. For each technology: purpose, rationale, alternatives
considered, benefits, trade-offs, security implications, and free-tier
limits. **Status column distinguishes implemented integrations from
proposed infrastructure and unverified external services** — nothing
proposed is claimed as running.

| Technology | Role in PaySplit | Status |
|---|---|---|
| Go | Implementation language | **Implemented** (go 1.26) |
| Gin | — (brief-listed HTTP framework) | **Not used** — chi chosen instead (see §2) |
| go-chi/chi | HTTP routing/middleware | **Implemented** v5.5.0 |
| PostgreSQL | Database + coordination store | **Implemented** (16; local/Compose/hosted) |
| Supabase | Possible PG hosting | **Proposed/compatible only** — no Supabase client/Auth/Storage integration |
| JWT | Access tokens | **Implemented** (`golang-jwt/jwt/v5`) + rotating refresh tokens |
| Paystack | Primary payment provider | **Implemented** (adapter; sandbox reads + fake suites verified) |
| Monnify | Secondary payment provider | **Implemented adapter; sandbox partial** (reads + 1 reserved acct; disbursements blocked on approval) |
| Bytid | KYC provider | **Implemented** (sandbox-verified journey) |
| Brevo SMTP | Email delivery option | **Proposed via generic SMTP sender; untested live** (no Brevo-specific sender) |
| PostgreSQL-backed coordination | Rate limiting, breakers, queue locks | **Implemented** (explicitly instead of Redis) |
| Docker | Packaging/local stack | **Implemented** (Dockerfile + Compose) |
| GitHub Actions | CI | **Implemented workflow; not yet executed on GitHub** (no push in scope) |
| Render | Proposed hosting | **Proposed blueprint only** (`render.yaml`); not deployed |

## 1. Go

- **Purpose:** the entire backend (API, worker, audit utility, tests).
- **Rationale:** single static binaries simplify the sandbox→deploy path;
  strong concurrency primitives fit the worker/queue model; `pgx` gives
  first-class PostgreSQL access; the test suite (305 test functions)
  compiles and runs anywhere with no services.
- **Alternatives considered:** Node/TypeScript (ecosystem speed, but
  weaker money-math discipline and runtime variance), Python/FastAPI
  (fast to write, similar concerns), Java/Spring (heavier ops footprint
  for this scope).
- **Benefits:** fast, memory-safe, excellent stdlib (crypto, HTTP),
  distroless-friendly static build.
- **Trade-offs:** smaller middleware ecosystem than Node; bcrypt login
  bursts are CPU-bound on small instances (measured in Phase 8).
- **Security:** memory safety removes whole bug classes; constant-time
  crypto from stdlib; no reflection-heavy frameworks in the hot path.
- **Free tier:** irrelevant locally; Go binaries run on any free container
  tier.
- **Toolchain note (B16):** the language version is pinned by `go.mod`, but
  the *toolchain patch* matters for security. The default `go1.26.0`
  toolchain carries stdlib advisories fixed in `go1.26.8`–`go1.26.11`;
  builds, CI, containers and deployment must use a patched, verified
  toolchain (see `KNOWN_ISSUES_AND_BLOCKERS.md`).

## 2. HTTP framework — chi chosen; Gin not used

The assessment brief lists Gin; the implementation uses **go-chi/chi**.

- **Purpose:** routing (`/v1` groups, admin group, webhooks), middleware
  composition (request ID, recover, access log, security headers, CORS,
  body limit, auth, DB rate limiting, audit, idempotency).
- **Rationale:** chi handlers are plain `net/http` handlers — services and
  tests use `httptest` without framework coupling; middleware is explicit
  and auditable (security-critical for this codebase); route parity with
  OpenAPI is test-asserted.
- **Alternatives:** Gin (faster routing, larger ecosystem — but its own
  context/engine coupling and 404/405 semantics differ from stdlib,
  complicating `httptest`-level integration tests), Echo, stdlib `ServeMux`
  (viable now, weaker grouping/middleware ergonomics when built).
- **Benefits:** tiny dependency surface (go.mod: chi, pgx, goose, jwt,
  uuid, x/crypto); easy multi-instance statelessness.
- **Trade-offs:** less "batteries included" (validation/serialization are
  hand-rolled strictly — which became a security feature: unknown-field
  rejection blocks mass assignment).
- **Security:** stdlib-compatible handlers keep auth middleware testable
  in isolation; no framework-specific session handling to misconfigure.
- **Free tier:** negligible footprint.

## 3. PostgreSQL

- **Purpose:** system of record (ledger, users, intents, jobs) **and**
  distributed coordination store (rate limits, breaker state, queue
  claims, idempotency).
- **Rationale:** money correctness needs transactions, row locks, unique
  constraints, and advisory locks — all native; one system to back up;
  `FOR UPDATE SKIP LOCKED` gives safe multi-worker queueing for free.
- **Alternatives:** MySQL (weaker JSON/skip-locked ergonomics for this
  design), SQLite (no concurrent multi-process coordination), MongoDB
  (wrong consistency model for a ledger).
- **Benefits:** mature, embeddable for tests (`embedded-postgres`), runs
  identically locally/Compose/hosted.
- **Trade-offs:** single instance is the availability ceiling (no
  HA/PITR on free tiers — mitigated by documented backup drills);
  coordination queries add small per-request DB load (measured: pool
  queues above 10 concurrent DB-heavy requests at default sizing).
- **Security:** parameterized queries everywhere (SQLi-tested), TLS via
  `sslmode` on hosted connection strings, least-privilege DB users are a
  deployment responsibility.
- **Free tier:** Render/Supabase free Postgres instances are small and
  may sleep/expire — acceptable for assessment sandbox, not for
  real-money production.

## 4. Supabase (proposed hosting, not an integration)

- **Purpose if adopted:** managed PostgreSQL hosting reachable via the
  standard `DATABASE_URL` (the codebase already targets a Supabase-style
  connection string in migration docs).
- **What is NOT implemented:** no Supabase Auth, Storage, Edge Functions,
  PostgREST, or supabase-js/gotrue client code exists; identity is
  PaySplit's own (bcrypt + JWT + refresh rotation).
- **Rationale for keeping it optional:** provider-neutral `DATABASE_URL`
  config means Render Postgres, Supabase, RDS, or local PG are
  interchangeable without code change.
- **Trade-offs/security:** hosted free tiers impose connection limits and
  project pausing; connection pooling (PgBouncer) matters if adopted —
  not yet exercised. Claiming "Supabase integration" would be false;
  the honest status is *compatible, proposed*.

## 5. JWT authentication

- **Purpose:** stateless access tokens (short TTL) + opaque rotating
  refresh tokens (peppered hash at rest, single-use, replay-rejected).
- **Rationale:** API clients (mobile/web/integrators) need bearer auth
  without server sessions; rotation bounds theft window; per-request
  DB re-read of role/tier makes revocation/demotion immediate despite
  stateless access tokens.
- **Alternatives:** server-side sessions (simpler revocation, but sticky
  state across instances), OAuth2/OIDC provider (operational overhead
  for a single-purpose API; retained as a future option), API keys
  (poor fit for user login/refresh UX).
- **Benefits:** horizontal API scaling; fine-grained expiry; testable
  without storage for access path.
- **Trade-offs:** access-token revocation is TTL-bounded; signing-key
  management (rotation, `JWT_SECRET` strength) is on the operator —
  production validation enforces minimum entropy/length.
- **Security:** issuer/audience pinning, algorithm pinning via library
  defaults, peppered refresh storage, password-reset session revocation,
  distributed rate limiting on auth endpoints.
- **Free tier:** none (pure computation).

## 6. Paystack (primary provider)

- **Purpose:** dedicated collection accounts, beneficiary transfers,
  transaction verification/listing, balances, signed webhooks.
- **Rationale:** assessment-targeted Nigerian provider; documented
  sandbox (`sk_test_…`) enables real read-flow verification; dedicated
  NUBAN + transfer APIs match the salary model exactly.
- **Alternatives:** Flutterwave (comparable), Monnify (adopted as
  secondary), bank-direct (licensing/operations out of scope).
- **Benefits:** primary provider with recipient-code transfers and
  rich verification endpoints; webhook + discovery reconciliation pair
  well for deposit assurance.
- **Trade-offs:** provider dialect leaks (status strings, envelope
  shapes) must be normalized behind the gateway — handled by adapters
  with documented-code classification (never message-substring guesses).
- **Security:** HMAC webhook verification with replay protection;
  keys only via env; test keys in tests are inert fixtures.
- **Free tier:** Paystack sandbox is free; live usage is fee-based per
  transaction (outside this assessment's no-real-money scope).

## 7. Monnify (secondary provider)

- **Purpose:** resilient second rail — reserved accounts, validated
  disbursements, independent failure domain for routing.
- **Rationale:** assessment expects multi-provider thinking; Monnify's
  reserved-account + disbursement APIs fit the model; its MFA
  (account authorization) requirement forces honest failover design.
- **Alternatives:** Flutterwave as secondary (evaluated during provider
  selection phases; Monnify reserved-account semantics matched F1).
- **Benefits:** explicit-destination transfers (no recipient-token
  dependency); sandbox read APIs verified through PaySplit.
- **Trade-offs:** disbursement approval gating and MFA make it
  ineligible for unattended routing until Monnify confirms otherwise —
  by design, eligibility stays off (`MONNIFY_MFA_ENABLED=true` default).
- **Security:** signature-verified webhooks; identity fingerprint is
  checked and bound *before* provisioning; no OTP is ever submitted by
  PaySplit.
- **Free tier:** sandbox free; disbursements pending approval (B2) and
  simulator access currently HTTP 403 (B1) — both external, documented.

## 8. Bytid (KYC provider)

- **Purpose:** BVN/NIN identity verification, authoritative demographic
  records, hosted liveness, face matching, signed result webhooks.
- **Rationale:** Nigerian identity coverage with a documented sandbox
  (deterministic test outcomes) and a liveness/face-match pairing that
  supports the ownership-tier model; replaced the earlier Dojah attempt
  after provider migration (see `KYC_PROVIDER_MIGRATION.md`).
- **Alternatives:** Dojah (initial candidate; migrated away), Smile ID,
  Veriff (global, pricier), manual document review (too slow).
- **Benefits:** sandbox enables the full Tier 3 journey end-to-end with
  recorded mismatch/replay/expiry evidence.
- **Trade-offs:** biometric/liveness strength is ultimately the
  provider's claim — sandbox passes do not prove production FAR/FRR;
  per-check pricing applies live.
- **Security:** PaySplit treats Bytid as *evidence*, not truth:
  authoritative-record matching, HMAC fingerprints, owner-bound
  single-use liveness sessions, fail-closed on missing data.
- **Free tier:** sandbox key tier is free; production verification is
  metered.

## 9. Email — Brevo SMTP configuration (proposed), Resend (implemented alt)

- **Purpose:** verification/reset mail and notifications.
- **Implemented:** `log` sender (dev/tests), generic **SMTP** sender
  (Mailpit locally), and **Resend** HTTP API sender.
- **Brevo status:** there is **no Brevo-specific sender**. Brevo's SMTP
  relay is *compatible* with the generic SMTP sender (host/credentials
  via `SMTP_*`), but that path is **untested live** and no real email
  has been sent from this codebase. Assessment credit for "Brevo
  integration" must therefore read *proposed/compatible*, not
  implemented — see traceability matrix.
- **Alternatives:** Resend (implemented), SendGrid/Postmark (similar
  API-sender pattern), self-hosted SMTP (ops burden).
- **Trade-offs:** three sender implementations are small; the open item
  is provider decision + approved test send, not engineering risk.
- **Security:** SMTP auth via env-only credentials; `PlainAuth` only over
  TLS-capable connections in production config; tokens in mail are
  single-purpose one-time tokens.
- **Free tier:** Brevo/Resend free tiers suit sandbox volumes.

## 10. PostgreSQL-backed distributed coordination

- **Purpose:** rate limiting, circuit-breaker sharing, scheduler
  claiming, queue leases — across API/worker instances, with no extra
  infrastructure.
- **Rationale:** every instance already depends on PostgreSQL for
  correctness; Redis would be a second system to secure, back up, and
  make consistent with ledger transactions (dual-write hazards).
- **Alternatives:** Redis (fast, but separate durability/consistency
  story), in-memory only (breaks multi-instance safety — rejected after
  Phase 7 analysis), etcd/ZooKeeper (operational overkill).
- **Benefits:** atomic fixed-window limiter (one upsert), breaker state
  with CAS + single-probe claim, row-lock queue claims — all
  transactionally consistent with money writes; degraded breaker mode
  falls back to local state instead of wedging on store errors.
- **Trade-offs:** fixed-window allows ~2× boundary burst; coordination
  costs indexed DB reads per call; PostgreSQL is now also the
  availability bottleneck (accepted, documented).
- **Security:** no new network service or credentials; all coordination
  inherits DB access control/TLS.
- **Free tier:** works on the smallest free Postgres; watch connection
  budgets (Phase 8 load findings).

## 11. Docker

- **Purpose:** reproducible packaging (multi-stage Go build → distroless
  non-root runtime with api+worker binaries) and local full stack
  (Postgres, Mailpit, api, worker with health-gated startup).
- **Alternatives:** bare binaries + systemd (simple, less portable),
  Kubernetes (disproportionate for assessment scope).
- **Benefits:** identical artifact locally and hosted; Compose gives a
  one-command onboarding path.
- **Trade-offs:** image build needs network for base modules on first
  build; free-tier Docker hosts still sleep (platform limit, not Docker's).
- **Security:** non-root distroless runtime, no shell/package manager in
  final image.

## 12. GitHub Actions (CI)

- **Purpose:** fmt/vet/build/full tests on embedded PostgreSQL, race
  subsets, gitleaks, govulncheck — with **no provider credentials**, so
  CI can never move money or call real providers.
- **Status:** workflow implemented (`.github/workflows/ci.yml`); it has
  **not yet executed on GitHub** because pushing was out of scope for
  Phases 7–9. Its steps mirror the locally-verified Phase 8/9 commands.
- **Alternatives:** GitLab CI, local-only hooks (weaker guarantees).
- **Trade-offs:** embedded-Postgres test runtime (~2 min suite) needs
  generous CI timeouts.
- **Security:** secret scanning (gitleaks config in-repo), vulnerability
  scanning (govulncheck); no secrets required by the workflow.

## 13. Render hosting (proposed)

- **Purpose if adopted:** zero-ops HTTPS hosting for api + managed
  Postgres via `render.yaml` blueprint (Docker runtime, `/readyz` health
  check, generated secrets for JWT/pepper).
- **Status:** **proposed only — nothing is deployed.** The blueprint is
  complete (env sets incl. Monnify/HMAC keys; worker kept off
  auto-migrate) but unexecuted.
- **Alternatives:** Supabase-only backend (no always-on worker — jobs
  would stall), Fly.io/Railway (comparable), a small VPS (full control,
  full ops burden).
- **Trade-offs:** free web services sleep and free Postgres is small —
  webhook/job timeliness suffers unless the worker runs continuously
  (paid/minimal process); region/limits must be re-verified at deploy
  time (blueprint comments say so).
- **Security:** platform TLS termination; `BASE_URL` must be the real
  https origin before provider webhooks are expected; secrets via
  dashboard/`sync:false` entries, never in git.

## 14. Salary identification, provenance and durable suspension (Phase 10)

- **Purpose:** prevent automatic distribution of non-salary credits (V1)
  and provenance-blind schedule spending (V2) without weakening crediting,
  reconciliation, or manual owner control.
- **Decision:** credit is unconditional on verified provider evidence;
  *distribution* is gated. A deposit becomes distributable automatically
  only after owner confirmation. Provenance is an append-only signed-delta
  ledger with per-user counters (identified / unconfirmed / deficit), not a
  mutable balance column, so every movement is auditable and reconcilable.
- **Why owner confirmation:** the Phase 10C.3 evidence audit established
  that Paystack narration and Monnify `paymentDescription` are
  sender-controlled free text, and sender identity is not payroll-purpose
  attestation. No provider-authenticated payroll signal exists in the
  integrated APIs, so heuristics (sender name, amount, payday) would be
  false-positive-prone (the friend-transfer counterexample) and are
  deliberately not used for eligibility.
- **Alternatives rejected:** auto-classification on trusted sender +
  narration (unsafe, forged by anyone who knows the pattern);
  amount/payday matching (defeated by identical amounts and variable
  salaries); blocking the credit instead of the distribution (the money
  did arrive; accounting must stay correct); manual-only product (loses
  the automation the assessment requires).
- **Trade-offs:** the user must confirm each salary deposit (by design); a
  reversal after funds were externalised creates a deficit that suspends
  automation until covered; activation reporting is O(users × deposits) at
  assessment scale.
- **Security:** sender accounts are versioned HMAC fingerprints (raw
  numbers never stored); previous keys keep rotation compatible; the
  suspension control is admin-only and fails closed on DB errors.
- **Coordination:** `system_controls` is a single-row-per-key table read
  inside distribution transactions; the durable flag supersedes
  per-instance config. Deliberately no Redis or second control plane.
- **Known limits:** cross-version payroll-source duplication after key
  rotation (B17); public-history/absence items remain in
  `KNOWN_ISSUES_AND_BLOCKERS.md`.

## Summary stance

Implemented and evidence-backed: Go, chi, PostgreSQL (+ coordination),
JWT, Paystack, Monnify adapter, Bytid, Docker, CI workflow (locally
mirrored). Proposed/compatible but unverified: Supabase hosting, Brevo
email delivery, Render deployment. Deliberately not used: Gin, Redis,
server-side sessions. That distinction is the assessment-honest story —
see `ASSESSMENT_REQUIREMENTS_TRACEABILITY.md`.
