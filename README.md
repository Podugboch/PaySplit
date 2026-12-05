# PaySplit

Automated salary routing for Nigeria: incoming salary payments are split into
savings and beneficiary payouts according to user-defined rules, with a full
double-entry ledger, KYC tiers, scheduling and an auditable payout trail.

All money is integer **kobo** (₦1 = 100 kobo). No floating point is used for
money anywhere in the codebase.

```
Paystack salary deposit ──► collection wallet ──► split engine ──► savings wallet
                                                     │
                                                     └──────────► Paystack transfers
                                                                  (beneficiaries)

Every movement posts balanced debit/credit entries to an append-only ledger.
```

## Features

| Area | Implemented | Notes |
|---|---|---|
| Auth | ✅ | Argon2id, JWT access tokens, rotating refresh tokens with reuse detection, email verification, password reset, revocation |
| KYC | ✅ | NIN/BVN + face match + liveness via Bytid, signed webhooks, state machine, tier limits |
| Wallets | ✅ | Collection + savings, ledger-backed balances, statements, receipts |
| Beneficiaries | ✅ | CRUD, bank directory, account resolution, Paystack transfer recipients |
| Split rules | ✅ | Fixed, percentage, savings, priority, activation, 100% conflict validation |
| Split engine | ✅ | Pure function, deterministic, floor rounding, explicit remainder, conservation invariant |
| Payments | ✅ | Paystack client, dedicated virtual accounts, transfers, verification, signed webhooks, reconciliation |
| Ledger | ✅ | Double-entry, immutable entries, balance-before/after, reversals, reconciliation |
| Scheduling | ✅ | Monthly/weekly/biweekly, duplicate-safe claiming, background worker |
| Notifications | ✅ | Persisted outbox, SMTP/Resend/log senders, retries |
| API docs | ✅ | OpenAPI 3.1 + Postman collection |
| Deployment | ✅ | Dockerfile, Compose, Render blueprint |

## Quick start

### Docker Compose (PostgreSQL + Mailpit + API + worker)

```bash
cp .env.example .env
# edit .env: set JWT_SECRET, REFRESH_TOKEN_PEPPER (openssl rand -base64 48)
docker compose up --build
```

- API: http://localhost:8080 (`/healthz`, `/readyz`)
- Mailpit UI: http://localhost:8025 (all dev email lands here)
- PostgreSQL: localhost:5432

Migrations run automatically at API startup (`AUTO_MIGRATE=true`) and are
serialized with a PostgreSQL advisory lock, so API and worker can start
together safely.

### Without Docker

Requires Go 1.26+ and PostgreSQL 16+:

```bash
createdb paysplit
export DATABASE_URL='postgres://localhost:5432/paysplit?sslmode=disable'
export JWT_SECRET="$(openssl rand -base64 48)"
export REFRESH_TOKEN_PEPPER="$(openssl rand -base64 32)"
go run ./cmd/api     # terminal 1
go run ./cmd/worker  # terminal 2
```

## Configuration

Every setting is an environment variable; see [`.env.example`](.env.example).
Nothing is hardcoded, and Paystack/Bytid clients **disable themselves** when
credentials are missing instead of fabricating success.

Key groups: database, JWT/auth, Paystack, Bytid (`KYC_PROVIDER=bytid`, `BYTID_API_KEY`, `BYTID_BASE_URL`, `BYTID_WEBHOOK_SECRET`), email, CORS/rate limiting,
worker, and KYC tier policy.

> KYC tier limits are **configurable product policy** for this assessment, not a
> claim about Nigerian regulatory limits. Tier 0 (no KYC) can receive salary but
> cannot disburse.

## Splitting semantics

Rules run in ascending `priority` (ties broken by rule id), making results
independent of input order:

- **fixed** – pay exactly `amount_kobo`; if it cannot be honoured the execution
  fails with an explicit insufficient-funds error (no silent partial payment).
- **percentage** – `floor(incoming × bps / 10000)`.
- **savings** – fixed or percentage amount transferred to the savings wallet.

```
incoming = total_allocated + remainder
```

The remainder always stays in the collection wallet. Rounding is floor-only, so
the engine can never allocate more than arrived. These invariants are covered by
table tests plus a 2,000-case randomized conservation test.

## Ledger model

Accounts are normal-side balanced (assets/expenses debit-normal, the rest
credit-normal) and every transaction must have equal debits and credits. Posted
entries are protected by database triggers: corrections are reversal
transactions, never updates or deletes. Wallet balances are a projection of
their liability account and are checked by reconciliation.

Core accounts:

| Code | Type | Purpose |
|---|---|---|
| `ASSET:PAYSTACK_CLEARING` | asset | Funds held at the provider |
| `LIABILITY:WALLET:<id>` | liability | One per user wallet |
| `LIABILITY:PAYOUT_PAYABLE` | liability | Reserved in-flight transfers |
| `EXPENSE:PAYOUT_FEES` / `REVENUE:FEE_INCOME` | expense/revenue | Fee plumbing |
| `EQUITY:OPENING_BALANCE` | equity | Opening balances |

## API documentation

- OpenAPI 3.1: [`docs/openapi.yaml`](docs/openapi.yaml) (validated with Redocly)
- Postman: [`postman/PaySplit.postman_collection.json`](postman/PaySplit.postman_collection.json)

Money-moving endpoints (`POST /v1/splits/execute`, retry, virtual account)
require an `Idempotency-Key` header; replays return the stored response with
`Idempotency-Replayed: true`.

## Testing

```bash
go test ./...          # unit + integration
go test -race ./...    # race detector
go vet ./...
```

Integration tests boot a **real embedded PostgreSQL**, run every migration and
exercise the HTTP API through `httptest` with fake Paystack/Bytid servers. They
cover: registration/login/refresh reuse detection, password reset, email
verification, KYC tiers and webhook signatures, beneficiary ownership, split
execution end-to-end, duplicate salary webhooks, concurrent deposit processing,
payout failure recovery/retry, KYC payout blocking, idempotency replays, ledger
immutability and reconciliation, scheduled execution and admin authorization.

No Docker daemon is required for the test suite.

## Demo recording

1. `docker compose up --build`, open Mailpit at http://localhost:8025.
2. Register a user via Postman; verify the email using the token in Mailpit.
3. Verify BVN via the KYC endpoint. Bytid's free sandbox key (`uvk_test_…`
   from https://www.bytid.com/sign-up) needs no funding: any 11-digit number
   ending in `00` is `not_found`, `99` simulates a registry outage, `98` is
   verified but face-not-matched, and anything else verifies against the
   sandbox record **Adaeze Okafor, dob 1990-01-15**. For liveness, create a
   session (`POST /v1/kyc/liveness/sessions`), open the returned `url`, then
   poll `GET /v1/kyc/liveness/{id}` (or the sandbox-only `simulate` route).
   Or set a tier in the database for a UI-only demo.
4. Add a beneficiary, then fixed/percentage/savings rules.
5. Simulate a salary deposit:
   ```bash
   PAYSTACK_SECRET_KEY=$PAYSTACK_SECRET_KEY ./scripts/simulate_paystack_webhook.sh \
     ada@example.com 60000000 salary_demo_1
   ```
   (Test-mode simulation, signed exactly like Paystack; it never moves money.)
6. Show wallets, statements, split execution, payouts and the admin
   reconciliation endpoint.

## Deployment

See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md). A Render blueprint is included in
[`render.yaml`](render.yaml).

## External integrations

- **Paystack** – real API client and HMAC-SHA512 webhook verification. Live
  sandbox behaviour (dedicated account availability, transfer OTP rules) could
  not be verified without account credentials.
- **Bytid** – real NIN/BVN lookup, face-match and hosted-liveness API client
  (`https://api.bytid.com/v1`, bearer `uvk_test_…`/`uvk_live_…`). Raw
  identifiers are never stored or logged; only the last four digits are
  persisted, and registry photos are never requested. Webhooks use Bytid's
  documented HMAC-SHA256 `Bytid-Signature: t=…,v1=…` scheme with a
  five-minute replay window and event-id deduplication. See
  [`docs/KYC_PROVIDER_MIGRATION.md`](docs/KYC_PROVIDER_MIGRATION.md) for why
  Bytid replaced the previous provider and how to configure it.

Neither provider is faked in production code: without credentials the endpoints
return explicit unavailable errors.

## Project layout

```
cmd/api, cmd/worker          entrypoints
internal/app                composition root
internal/auth|user|kyc|wallet|beneficiary|split|payout|webhook|ledger|
         notification|scheduler|worker|payment|middleware|audit|database|config
migrations/                 goose SQL migrations (embedded)
docs/                       OpenAPI, tool choices, deployment, progress
postman/                    Postman collection
tests/                      API integration tests (embedded PostgreSQL)
scripts/                    signed webhook simulator
```

## Security

Argon2id passwords, short-lived JWT access tokens, peppered refresh-token
hashes, single-use tokens, ownership checks on every resource, strict JSON
decoding, parameterized SQL, webhook signature verification, idempotency keys,
rate limiting, CORS allow-lists, security headers, audit logging and safe error
messages. Passwords, tokens, BVN and NIN are never logged.

## License

MIT – see [LICENSE](LICENSE).
