# Tool choices and trade-offs

This document explains every significant dependency and design decision, what
was rejected, and where free tiers or sandbox limits apply.

## Language and runtime

**Go 1.26** – static binary, excellent concurrency for workers, strong typing
for money. `golangci-lint` was not available in the environment; `go vet` is used
in CI instructions.

## PostgreSQL access: pgx v5

`github.com/jackc/pgx/v5` with `pgxpool`. Chosen over `database/sql` because it
exposes PostgreSQL specifics this project relies on: `FOR UPDATE SKIP LOCKED`
job claiming, advisory locks for migrations, `jsonb`, `inet`, and precise
transaction control. `database/sql` is used only by the goose migration runner.

## HTTP router: chi

`github.com/go-chi/chi/v5` – idiomatic `net/http`, tiny API, composable
middleware, no reflection-based binding. Gin was rejected because it brings its
own context type and more magic than this API needs.

## Authentication

- **Argon2id** (`golang.org/x/crypto/argon2`), 64 MiB / 3 iterations / 2 lanes,
  PHC-encoded with a random salt. Chosen over bcrypt for memory-hardness.
- **JWT** (`github.com/golang-jwt/jwt/v5`), HS256, 15-minute access tokens with
  issuer/audience/type validation.
- **Refresh tokens** are opaque 256-bit values stored only as peppered SHA-256
  hashes, rotated on every use with family-wide revocation on reuse. Access
  tokens are intentionally stateless and short-lived; logout revokes the refresh
  family.

## Migrations: goose

`github.com/pressly/goose/v3` with embedded SQL (`migrations/embed.go`), applied
at startup under a PostgreSQL advisory lock. golang-migrate was the alternative;
goose's Go API and embedded FS support fit better. Every migration has a Down
section.

## Money representation

`int64` kobo everywhere, wrapped by `internal/money.Kobo` for formatting and
basis-point math. No `float64`, no decimal dependency. Percentage allocations
floor to the kobo and the remainder is explicit.

## Why no Redis

The brief says "Redis only where genuinely useful". This deployment is a single
API instance plus workers, and every durability requirement is better served by
PostgreSQL:

- background jobs → `jobs` table with `FOR UPDATE SKIP LOCKED`
- idempotency → `idempotency_keys` table
- rate limiting → in-process token bucket (per IP/user)
- refresh-token revocation → PostgreSQL

Adding Redis would introduce a second stateful dependency without changing any
guarantee. When scaling the rate limiter across API replicas, a Redis-backed
limiter is the obvious upgrade; the middleware is isolated so it can be swapped.

## Payments: Paystack

`internal/payment/paystack` is a typed client for banks, resolution, customers,
dedicated accounts, transfer recipients, transfers and transaction
verification. Webhooks are authenticated with HMAC-SHA512 of the raw body
(`X-Paystack-Signature`), deduplicated by `(provider, event_id)` and processed
idempotently. Transfer references are unique and reused across retries, so a
network failure cannot double-send.

**Sandbox limitations:** actual dedicated-account bank availability and transfer
OTP behaviour depend on the Paystack account. Those paths are implemented but
could not be verified against a live sandbox without credentials. The test suite
uses a fake Paystack HTTP server; the demo simulator signs real webhook bodies.

## KYC: Bytid

`internal/kyc/bytid.go` calls Bytid's documented API
(`https://api.bytid.com/v1`, official reference at https://www.bytid.com/docs):
bearer auth (`uvk_test_…` sandbox / `uvk_live_…` live), `POST /identity/bvn`
and `/identity/nin` lookups, `/identity/bvn/face-match` and
`/identity/nin/face-match` (selfie or a passed `liveness_session_id`), hosted
liveness sessions (`POST`/`GET /liveness/sessions…`, plus the sandbox-only
simulate hook), and `GET /verifications…` for status/duplicate recovery. Every
response uses the `{success, data, request_id}` envelope, so outcomes are
decided on `data.status` (`verified`/`not_found`/`failed`), `field_matches`,
`face_match` and `duplicate_check` — never on the HTTP code alone. Raw NIN/BVN
values are never persisted or logged (Bytid only returns masked numbers here);
only `****last4` is stored, and `include_photo` is never requested.

Bytid replaced the previous provider because its sandbox is free and
deterministic (outcome chosen by the last two digits of the test number),
one API covers BVN, NIN, face match and liveness, and every check carries an
idempotency `reference`. See `docs/KYC_PROVIDER_MIGRATION.md`.

**Webhooks:** Bytid signs with `Bytid-Signature: t=<unix>,v1=<hex
HMAC-SHA256(BYTID_WEBHOOK_SECRET, "<t>.<raw body>")>`. PaySplit verifies with
constant-time comparison, rejects timestamps outside five minutes, and
deduplicates on the Bytid event id in `webhook_events`. A selfie-only face
match reports liveness `not_checked`, so it never grants the liveness tier;
only a face match driven by a passed liveness session does.

**KYC tiers:** tier limits are product policy (environment-configured), not
claims about regulatory limits.

## Email

A `Sender` interface with three implementations:

- **log** – development default; logs metadata only (never token-bearing bodies)
- **SMTP** – works with Mailpit locally and any transactional provider
- **Resend** – free-tier HTTP API for deployment

Messages are persisted in an outbox and retried by the worker.

## Background processing

A PostgreSQL job queue (`internal/worker`) with exponential backoff, dead-letter
status, panic recovery and `SKIP LOCKED` claiming. The scheduler claims due
pay-cycles inside a transaction and advances `next_run_at` before enqueueing, so
two scheduler instances can never run the same occurrence twice.

## Testing: embedded PostgreSQL

`github.com/fergusstrange/embedded-postgres` is a **test-only** dependency. The
environment had no Docker daemon, so integration tests download and run a real
PostgreSQL binary instead of using sqlite or mocks. This keeps tests honest:
migrations, triggers, advisory locks, `FOR UPDATE` and `SKIP LOCKED` are all
exercised for real. Binaries are fetched from Maven Central on first run.

## Deployment

Render is configured via `render.yaml` (free web tier + free PostgreSQL). Fly.io
or Railway would work equally well; Render was chosen because its blueprint
format captures web, worker and database in one file. Free-tier terms change
frequently and should be re-checked.

## Soft skills of the design

- Dependency direction: pure engine → domain services → composition root.
- `split.ManualExecutor` and `payout.Provider` are small interfaces implemented
  by outer layers, avoiding import cycles.
- Every list endpoint returns `[]` rather than `null`.
