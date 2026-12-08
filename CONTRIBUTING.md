# Contributing to PaySplit

Thanks for your interest in PaySplit — a Go/PostgreSQL backend API for
salary routing with a double-entry ledger. This guide explains how to set
up a local environment, run the tests, and propose changes that meet the
project's financial-integrity bar. For the deep architecture, start with
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
[`docs/DEVELOPER_ONBOARDING.md`](docs/DEVELOPER_ONBOARDING.md), and
[`docs/TECHNICAL_DECISIONS.md`](docs/TECHNICAL_DECISIONS.md).

## Project architecture and directory structure

| Path | Purpose |
|---|---|
| `cmd/api/`, `cmd/worker/`, `cmd/payout-audit/` | Entrypoints: HTTP API, background worker, read-only payout audit |
| `internal/app/` | Composition root — wiring, router, routing descriptors |
| `internal/auth/`, `internal/user/`, `internal/audit/` | Auth/sessions/tokens, profiles, append-only security audit log |
| `internal/kyc/` | Bytid client, verification tiers, identity fingerprints |
| `internal/wallet/`, `internal/ledger/` | Wallets over the balanced double-entry ledger |
| `internal/split/`, `internal/payout/`, `internal/salaryid/` | Split rules/execution, payouts & intents, salary identification & provenance |
| `internal/payment/` (`gateway/`, `paystack/`, `monnify/`, `routing/`) | Provider-neutral gateway, adapters, evidence-gated routing |
| `internal/webhook/`, `internal/worker/`, `internal/scheduler/` | Webhook ingestion, PostgreSQL job queue, salary schedules |
| `internal/resilience/`, `internal/opsalerts/`, `internal/middleware/` | Breakers/retries/health, durable alerts, auth/CORS/rate-limit/idempotency |
| `internal/database/`, `internal/config/`, `internal/money/`, `internal/httpx/`, `internal/logging/`, `internal/notification/` | Pool & migration helpers, env config, integer-kobo money, HTTP helpers, logging, email senders |
| `internal/testsupport/` | Embedded-PostgreSQL test harness |
| `migrations/` | Goose SQL migrations (embedded, `00001`–`00016` at time of writing) |
| `docs/`, `postman/`, `scripts/`, `tests/` | Runbooks & reports, Postman collection, backup/webhook-simulator scripts, integration suite |

Design invariants worth knowing before changing behaviour:
[`docs/PSEUDOCODE.md`](docs/PSEUDOCODE.md) describes the implementation in
plain English, and
[`docs/SECURITY_AND_FINANCIAL_SAFETY.md`](docs/SECURITY_AND_FINANCIAL_SAFETY.md)
is the consolidated security/financial-safety model.

## Local development environment

Requirements (no `sudo` needed for any path):

- **Go** — pinned to **1.26.11** (`go.mod` toolchain; CI uses `1.26.11`).
  Verify with `go version`.
- **PostgreSQL 16** reachable at `DATABASE_URL`, **or Docker** (preferred
  for the full local stack). Docker Compose starts PostgreSQL, Mailpit
  (SMTP capture UI on `:8025`), the API (`:8080`), and the worker.
- `openssl` for generating local secrets.

Provider sandbox keys are **optional** locally: the test suite and mock
workflows need no keys and make no external calls.

```sh
git clone https://github.com/Podugboch/PaySplit.git paysplit && cd paysplit
cp .env.example .env        # then edit values (never commit .env)

# Generate the secrets the template leaves blank (never print/commit them):
openssl rand -hex 32        # JWT_SECRET
openssl rand -hex 32        # REFRESH_TOKEN_PEPPER
openssl rand -hex 32        # KYC_IDENTITY_HMAC_KEY        (version: KYC_IDENTITY_HMAC_KEY_VERSION=v1)
openssl rand -hex 32        # SALARY_SENDER_HMAC_KEY       (version: SALARY_SENDER_HMAC_KEY_VERSION=v1)
```

Option A — Docker Compose (recommended):

```sh
docker compose up --build       # or: make docker-up
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8025/      # Mailpit UI (captured mail; tokens included)
```

`GET /readyz` additionally checks the database — wait on it before
sending traffic.

Option B — Native Go with your own PostgreSQL 16:

```sh
createdb paysplit
set -a; . ./.env; set +a
go run ./cmd/api        # terminal 1 (migrations run automatically when AUTO_MIGRATE=true)
go run ./cmd/worker     # terminal 2
```

The [`Makefile`](Makefile) wraps these: `make build`, `make test`,
`make race`, `make vet`, `make run-api`, `make run-worker`,
`make docker-up`, `make docker-down`.

## Environment configuration

[`.env.example`](.env.example) is the source of truth — fully commented by
section (application, database, auth, Paystack, Bytid, Monnify, email,
HTTP security, workers, resilience, routing, KYC tier policy). Essentials:

- `DATABASE_URL`, `AUTO_MIGRATE=true` (applies embedded migrations at
  startup under a PostgreSQL advisory lock)
- `BASE_URL` (must be `https://…` in production; provider webhooks need it)
- `JWT_SECRET`, `REFRESH_TOKEN_PEPPER`, `KYC_IDENTITY_HMAC_KEY`,
  `SALARY_SENDER_HMAC_KEY` (+ `_VERSION` / `_PREVIOUS_KEYS` rotation)
- `PAYSTACK_*`, `BYTID_*` (`uvk_test_…` sandbox), `MONNIFY_*`
  (`MONNIFY_MFA_ENABLED=true` — never disable without Monnify confirmation)
- `EMAIL_PROVIDER` (`log` dev | `smtp` | `resend` | `brevo`),
  `EMAIL_FROM` (must be a sender verified with the chosen provider)
- `ROUTING_AUTO_FAILOVER_ENABLED=false` — keep false outside isolated tests
- `SANDBOX_ASSESSMENT=true` only for an explicitly sandbox, publicly
  hosted assessment deployment (rejects live keys/endpoints while set)

Production config validation fails fast on weak/short secrets or a
non-HTTPS `BASE_URL`. **Never commit `.env`; never paste secret values
into issues, PRs, docs, or chat.** Rotate any sandbox key that was ever
shared.

## Branch naming

Work on a topic branch, never directly on `main`:

- `feat/<slug>`, `fix/<slug>`, `docs/<slug>`, `test/<slug>`, `chore/<slug>`
  for ordinary changes
- `release/paysplit-final/<sequence>-<slug>` for staged assessment slices,
  following the existing history

## Commit messages

Use short conventional-style subjects matching repository history, e.g.
`feat(email): add Brevo HTTPS API sender`, `fix(config): reject sandbox
Monnify in production`, `docs: add deployment runbook`. Keep the subject
imperative and specific; put detail in the body when the *why* is not
obvious.

## Testing and linting requirements

Before opening a PR, all of the following must pass locally (the same
gates CI enforces in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```sh
gofmt -l .                  # must print nothing
go vet ./...                # or: make vet
go build ./...              # or: make build
go test ./... -count=1      # embedded PostgreSQL + fake providers; no keys, no external calls
```

CI additionally runs race-detector subsets on concurrency-sensitive
packages, `gitleaks` secret scanning (`.gitleaks.toml`), and
`govulncheck`. Gated extras (process-crash and load tests) exist behind
environment flags in `tests/` — see the Testing section of the
[README](README.md#testing). Add tests for new behaviour; money,
identity, and webhook paths need adversarial cases (replay, wrong owner,
duplicate delivery), not only happy paths.

## Database migration standards

- Migrations live in `migrations/` in Goose format, embedded at build
  time (`00001`–`00016` currently). **Never edit an applied migration** —
  add the next numbered file.
- Prefer additive, backward-compatible changes; anything destructive
  needs an explicit justification and a rollback note in the PR.
- Migrations run under a PostgreSQL advisory lock (`AUTO_MIGRATE=true`),
  so many instances can start safely; keep that property (no
  instance-local DDL assumptions or external calls in migrations).
- Schema changes that affect ledger, fingerprints, or idempotency keys
  are financial-integrity changes — see below and call them out in the PR.

## API and OpenAPI documentation updates

- Any route/behaviour change must update
  [`docs/openapi.yaml`](docs/openapi.yaml) in the same PR — parity with
  the live router is test-asserted. Update the Postman collection
  (`postman/`) when request/response shapes change, and cURL examples in
  `docs/API_CURL_EXAMPLES.md` when flows change.
- Preserve API conventions: error envelope
  `{"error":{"code":…,"message":…}}`, bounded `?limit=&offset=` lists,
  `Idempotency-Key` required on money-moving POSTs, owner-scoped queries
  (other users' objects return 404, not 403 leaks).

## Financial integrity requirements

This codebase moves (sandbox) money; changes to these areas get extra
scrutiny:

- Money is integer kobo (`internal/money/`) — no floats for amounts.
- Ledger entries must balance; append-only audit/ledger history is never
  rewritten. Uncertain provider outcomes stay **unknown** with funds
  reserved until an authoritative answer — never fabricate provider
  success, never submit a transfer twice on a guess.
- Every money-moving POST requires an idempotency key and must be safe
  under duplicates/retries; webhook handling must dedupe and verify
  signatures (see `docs/WEBHOOK_RESILIENCE.md`).
- Identity/KYC data: raw BVN/NIN are never stored or logged — only
  versioned HMAC fingerprints (`internal/kyc/`). Don't log tokens,
  secrets, or PII anywhere.
- Fail closed: routing, KYC tiering, and salary classification deny by
  default when evidence is missing or stale
  (`docs/AUTOMATIC_FAILOVER_POLICY.md`, `docs/RECONCILIATION_STRATEGY.md`).

## Pull request and code review procedures

1. Open the PR against `main` using the pull-request template; link the
   issue it addresses (`Closes #…` where applicable).
2. Fill in testing evidence (exact commands + results), migration impact,
   and security/financial-integrity notes honestly — including what you
   did **not** test.
3. Expect CI (fmt/vet/build/test, race subsets, gitleaks, govulncheck)
   to be green; address review comments by pushing follow-up commits.
4. Call out anything user-visible: new env vars, config validation
   changes, OpenAPI changes, or deployment notes for `render.yaml` /
   runbooks (`docs/DEPLOYMENT.md`, `docs/RENDER_FREE_DEPLOYMENT.md`).

## Secret management and credential protection

- `.env` is gitignored — never commit it, `.env.*` variants, or filled-in
  Postman environments. `.env.example` contains placeholders only.
- Generate secrets locally (`openssl rand -hex 32`); sandbox/test keys
  only in contributions — never live provider keys.
- CI runs `gitleaks` (`.gitleaks.toml`); if a secret is ever committed or
  shared, it must be treated as exposed and **rotated at the provider**,
  not merely deleted from git history.
- Report suspected credential exposure privately per
  [SECURITY.md](SECURITY.md), never in a public issue.

## Code of Conduct

Participation in this project is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md). Security reports follow
[SECURITY.md](SECURITY.md) instead of public issues.
