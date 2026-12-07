# Developer Onboarding Guide

Date: 2026-12-07. Goal: from a fresh clone to a running API + worker, a
registered test user, and a green test suite — **without sudo and without
any provider keys**. Estimated time: 15 minutes (local DB via Docker) or
20 minutes (native PostgreSQL).

> **Mock vs sandbox — read this first.** PaySplit has two very different
> "it works" modes:
>
> | | Mock/fake workflow (default for tests + local dev) | Provider sandbox workflow |
> |---|---|---|
> | Providers | In-process fakes (`tests/harness_test.go`) or local log email | Real Paystack/Bytid/Monnify **test-mode** APIs |
> | Keys needed | None | Owner-obtained sandbox keys in `.env` (never commit) |
> | Money | Fake kobo only | Sandbox (Monnify simulator currently HTTP 403; Paystack/Bytid sandbox read flows verified) |
> | Evidence value | Proves PaySplit logic | Proves provider integration — recorded separately, never conflated |
>
> Start mock. Only touch sandbox keys when a task explicitly says so.

## 1. Clone and prerequisites

```sh
git clone <repository-url> paysplit && cd paysplit
go version            # need Go ≥ 1.26
docker --version      # optional — used only for the Compose path below
```

No other tooling is required: tests embed their own PostgreSQL.

## 2. Configure environment

```sh
cp .env.example .env
openssl rand -hex 32   # paste into JWT_SECRET
openssl rand -hex 32   # paste into REFRESH_TOKEN_PEPPER
openssl rand -hex 32   # paste into KYC_IDENTITY_HMAC_KEY (keep KYC_IDENTITY_HMAC_KEY_VERSION=v1)
openssl rand -hex 32   # paste into SALARY_SENDER_HMAC_KEY (keep SALARY_SENDER_HMAC_KEY_VERSION=v1)
```

The sender HMAC key set must be backed up with the database: fingerprints of
payroll sources cannot be recomputed without it. Rotate by bumping the
version, setting the new key, and moving the old material to
`SALARY_SENDER_HMAC_PREVIOUS_KEYS` as `v<old>:<material>`.

Edit `.env`:

- `DATABASE_URL` — your PostgreSQL (Compose overrides it inside containers).
- Leave provider keys empty for mock/local work: Paystack calls then fail
  closed at the provider layer and KYC reports `kyc_not_configured` —
  that's correct behavior, not a broken setup. (For the API to boot in
  `development`, template defaults suffice; production validation is
  stricter.)
- `EMAIL_PROVIDER=log` prints mail to the log — perfect for local
  verification/reset flows. `smtp` + Mailpit via Compose, or `resend`,
  deliver for real.
- Keep `ROUTING_AUTO_FAILOVER_ENABLED=false` and
  `MONNIFY_MFA_ENABLED=true`.

`.env` is gitignored. **Never** commit it, paste it into issues/PRs, or
print secret values.

## 3. Connect PostgreSQL and run migrations

**Docker path (recommended):**

```sh
docker compose up -d postgres mailpit   # PG on :5432, Mailpit UI :8025
```

**Native path:** create any empty database and point `DATABASE_URL` at it
(e.g. `createdb paysplit` if you have PostgreSQL installed locally).

Migrations (goose, embedded) run automatically at startup when
`AUTO_MIGRATE=true`: versions 00001–00015 create users, ledger, KYC,
intents, routing, queue, alerts, rate-limit/breaker tables, salary
identification/provenance, notification dedupe, and the durable suspension
control. They are serialized with a PostgreSQL advisory lock, so api +
worker starting together is safe. Verify with `curl localhost:8080/readyz`
after §4.

## 4. Start the API and the worker

```sh
go run ./cmd/api        # terminal 1 — http://127.0.0.1:8080
go run ./cmd/worker     # terminal 2 — jobs, scheduler, reconciliation, alerts
```

Or all-in-one with Docker: `docker compose up --build` (adds Mailpit).

Health checks:

```sh
curl -s http://127.0.0.1:8080/healthz    # {"status":"ok"}
curl -s http://127.0.0.1:8080/readyz     # database-backed readiness
```

## 5. Register a test user and authenticate

```sh
export BASE="http://127.0.0.1:8080"
curl -s -X POST "$BASE/v1/auth/register" -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"<your-password>","first_name":"Ada","last_name":"Okafor"}'
curl -s -X POST "$BASE/v1/auth/login" -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"<your-password>"}' | jq
export ACCESS="<paste access_token from login response>"
curl -s "$BASE/v1/users/me" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/wallets" -H "Authorization: Bearer $ACCESS"   # collection + savings created at registration
```

Worked examples for every journey (KYC, beneficiaries, splits, payouts,
admin): [`API_CURL_EXAMPLES.md`](API_CURL_EXAMPLES.md). API reference:
[`openapi.yaml`](openapi.yaml) — import `postman/` collection + environment
template for a GUI.

## 6. Understand the sandbox integrations (when you get there)

| Provider | Sandbox meaning | What is proven | What is still gated |
|---|---|---|---|
| Paystack | `sk_test_…` keys + test base URL | Adapter + fake-suite journeys; sandbox read flows | Live-key anything (never in dev) |
| Bytid | `uvk_test_…` keys; deterministic test numbers (suffix rules) + hosted liveness simulator | Full KYC journey incl. Tier 3, mismatch/replay/expiry rejections | Production biometric strength |
| Monnify | Sandbox base URL + contract code | Auth/banks/balance reads; one reserved account; duplicate protection | **Disbursements (approval pending), simulator deposit (HTTP 403)** |

Sandbox evidence lives in `SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md` and
`KYC_FINAL_ACCEPTANCE_REPORT.md` — read them before claiming any sandbox
result. Additional provisioning/provider calls require explicit owner
approval (see `KNOWN_ISSUES_AND_BLOCKERS.md`).

## 7. Execute tests

```sh
go test ./... -count=1            # full suite — embedded PG, fakes, no keys (~2 min)
go test ./tests/ -run TestPhase8Security -v
go vet ./... && go build ./...
```

Gated suites (opt-in env flags, documented in
`COMPREHENSIVE_TEST_REPORT.md`): process-crash (`PAYSplit_PROCESS_CRASH_TEST=1`),
load (`PAYSplit_LOAD_TEST=1`). A green full suite plus vet/build is the
baseline every change must preserve.

## 8. Access API documentation

- OpenAPI: open `docs/openapi.yaml` in any OpenAPI 3.1 viewer/editor.
- Postman: import `postman/PaySplit.postman_collection.json` and
  `postman/PaySplit.postman_environment.json`, select the environment,
  set `baseUrl`, `userEmail`, `userPassword` (secret), then paste tokens
  from §5 responses into the secret variables locally.
- Route parity is enforced by `TestOpenAPIMatchesRouter` — if you
  add a route, update `openapi.yaml` + Postman in the same change.

## 9. First-week reading map

1. `ARCHITECTURE.md` — system, workflows, diagrams.
2. `SECURITY_AND_FINANCIAL_SAFETY.md` — invariants you must not break.
3. `KYC_SECURITY_ARCHITECTURE.md` — identity ownership model.
4. `AUTOMATIC_FAILOVER_POLICY.md` + `PAYMENT_ROUTING_ARCHITECTURE.md` — why money never resubmits on ambiguity.
5. `TECHNICAL_DECISIONS.md` — why each technology was chosen (and what wasn't).
6. `PHASE_10_ACCEPTANCE_REPORT.md` + `SALARY_IDENTIFICATION_DESIGN.md` —
   why automatic distribution waits for owner confirmation and how
   provenance/suspension work.
7. `PHASE_8_ACCEPTANCE_REPORT.md` + `KNOWN_ISSUES_AND_BLOCKERS.md` — current evidence and open gates.
