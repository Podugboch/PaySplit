# Final engineering audit

Date: 2026-12-05
Scope: the complete PaySplit repository (11,616 lines of Go, 68 test functions).
Nothing was committed or pushed.

## 1. Verification commands and actual results

| Command | Result |
|---|---|
| `go build ./...` | **PASS** (no output, exit 0) |
| `go vet ./...` | **PASS** (no findings) |
| `staticcheck ./...` (2026.2.2 / 0.8.2) | **PASS** (no findings after fixes below) |
| `go test ./... -count=1` | **PASS** – all packages; integration suite `ok .../tests 37.8s` |
| `go test -race ./... -count=1` | **PASS** – integration suite `ok .../tests 86.8s` |
| `gofmt -l .` | **PASS** (no unformatted Go files) |
| OpenAPI lint (`npx @redocly/cli lint docs/openapi.yaml`) | **PASS** – "Your API description is valid" |
| Postman collection structural check | **PASS** – 51 requests, all paths exist in OpenAPI, all JSON bodies valid |
| YAML parse (`docker-compose.yml`, `render.yaml`, `openapi.yaml`) | **PASS** |

The integration suite boots a real embedded PostgreSQL server, applies all
migrations, and drives the HTTP API through `httptest` with fake Paystack and
Bytid servers.

## 2. Compilation and editor diagnostics

- The reported red underline on `cfg.PaystackPreferredBank` in
  `internal/app/app.go` is **not a code error**:
  - field declared at `internal/config/config.go:50`
  - populated from `PAYSTACK_PREFERRED_BANK` at `config.go:120`
  - consumed at `internal/app/app.go:134`
- `go build`, `go vet` and a freshly installed `gopls v0.24.0`
  (`gopls check internal/app/app.go internal/config/config.go`) all report no
  diagnostics. The underline was stale editor/gopls state; reload the VS Code
  window (or restart the language server) to clear it.
- No unused imports, undefined fields or compile errors remain. `staticcheck`
  found four style issues and one dead function, all fixed:
  - redundant struct literals in auth/beneficiary/scheduler handlers → direct
    type conversions
  - unused `formatTime` helper in `internal/ledger/service.go` → removed
  - identical-expression warning in a rate-limiter test → rewritten

## 3. Database migrations

- Every integration run migrates a **fresh, empty PostgreSQL** from zero: PASS.
- Added `TestMigrationsRollbackAndReapply`: goose `DownTo(0)` on the live schema
  leaves **zero** application tables (only `goose_db_version`), then `Up`
  rebuilds the full schema and the five core tables are present: PASS.
- All Down sections are correct and dependency-ordered; all Up sections contain
  proper CHECK constraints, foreign keys, partial unique indexes and the
  append-only triggers.
- Migrations are serialized by a PostgreSQL advisory lock, so API and worker can
  start together safely.

## 4. Authentication, authorization and ownership

Verified by code inspection and integration tests:

- Argon2id password hashing with random salts; constant-time verification.
- JWT access tokens validate signature, `HS256` algorithm, issuer, audience,
  expiry and `typ=access`; 15-minute lifetime.
- Refresh tokens are opaque, stored only as peppered SHA-256 hashes, rotated on
  every use; **reuse revokes the whole token family** (tested).
- Password reset revokes all refresh tokens (tested); email verification tokens
  are single-use (tested).
- Every user-facing repository query is scoped by `user_id`
  (`WHERE id = $1 AND user_id = $2`), including wallets, beneficiaries, rules,
  executions, payouts, schedules and virtual accounts. Cross-user access returns
  404 (tested for beneficiaries, wallets, executions and payouts).
- Admin ledger reconciliation requires the `admin` role from the JWT (tested).
- Webhooks use signatures, not bearer auth; all protected routes require a
  bearer token (tested).

Accepted trade-offs (not defects):

- Access tokens are stateless, so a suspended user keeps access for at most the
  15-minute token lifetime.
- Rate limiting is in-process; it is per-instance when scaled horizontally.

## 5. Split engine

Verified by unit tests plus a 2,000-case randomized property test:

- Integer kobo only; percentages are basis points and floor-rounded.
- Priority ordering with deterministic rule-id tie-break, independent of input
  order.
- Explicit remainder retained in the collection wallet;
  `incoming = allocated + remainder` is asserted after every calculation.
- Fixed rules that exceed available funds return `InsufficientFundsError`
  (no silent partial payments); no negative or zero-kobo allocations.
- Edge cases added in this audit: 100% allocation, fixed amount exactly equal to
  incoming, 100% + savings failing, tiny percentages rounding to zero and being
  skipped, savings exceeding the remaining balance.
- Zero-kobo percentage results are skipped, never emitted as empty allocations.

## 6. Ledger

- Every posted transaction must have equal debit and credit totals; otherwise
  `ErrUnbalanced` (tested).
- Account rows are locked in deterministic id order; no account may end with a
  negative balance, enforcing no-overspending at the ledger layer.
- Entries are immutable: database triggers reject UPDATE/DELETE even for the
  owner (tested).
- Reversals post exact opposite entries and restore pre-transaction balances;
  double reversal returns `ErrAlreadyReversed` (tested in this audit).
- Reconciliation recomputes each account from entries, checks global
  debit/credit equality and compares wallet projections to their ledger
  accounts (tested; returns `balanced: true` after all money flows).
- Wallet projections are updated in the same transaction as ledger postings.

## 7. Webhooks and idempotency

- Paystack: hex HMAC-SHA512 over the raw body with the secret key, verified with
  `hmac.Equal`; invalid signature returns 401 (tested).
- Bytid: `Bytid-Signature: t=…,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>`
  verified in constant time with a five-minute replay window; invalid or
  expired signature returns 401 (tested).
- Events are stored under `UNIQUE(provider, event_id)`; duplicate deliveries are
  acknowledged without reprocessing (tested for salary deposits and liveness).
- Money-moving endpoints require `Idempotency-Key`; replayed requests return the
  stored response with `Idempotency-Replayed: true`, and key reuse with a
  different payload returns 422 (tested).
- Provider references are unique, so retried provider calls cannot double-send.

## 8. Payout retries and duplicate-transfer prevention

- Unique constraints on `payouts.allocation_id` and `payouts.reference`, plus
  row-level locks around claim/settle/fail transitions.
- Failed transfers reverse reserved funds back to the wallet (tested).
- Retry re-reserves funds and reuses the same provider reference; provider
  verification resolves ambiguous network failures.
- **Bug found and fixed in this audit:** `RetryPayout` checked the payout status
  before taking the row lock, so two concurrent retries could both re-reserve
  funds. It now locks first, then checks ownership/status/limits. A new
  concurrency regression test asserts exactly one retry succeeds, one is
  refused, and the wallet is debited once.
- If the provider reports success after a payout was marked failed, the code
  deliberately does **not** double-settle; it logs a critical condition for
  manual reconciliation.

## 9. API and worker startup

A new process-level test builds and runs the **real binaries** against the
embedded PostgreSQL:

- `cmd/api` answers `/healthz` and `/readyz` (database ping) and shuts down
  gracefully on SIGTERM.
- `cmd/worker` starts, stays alive polling for jobs, and shuts down gracefully
  on SIGTERM.

Both PASS. The full job pipeline (deposit → split → payout → notification),
scheduler claiming and reconciliation are additionally exercised in-process.

## 10. OpenAPI and Postman

- A new `TestOpenAPIMatchesRouter` walks the actual chi router and compares every
  method/path with `docs/openapi.yaml`: no documented-but-missing or
  implemented-but-undocumented operations.
- Postman: valid v2.1 collection, 17 variables, 51 requests across 13 folders;
  every request path exists in OpenAPI and every raw JSON body parses. Login and
  create requests populate collection variables automatically; webhook requests
  sign their bodies with CryptoJS pre-request scripts.

## 11. Security findings

Fixed in this audit:

- **Sensitive data could reach logs.** Provider network errors wrapped
  `*url.Error`, whose message includes the request URL and any query-string
  identity numbers. Provider errors are now reduced to generic messages
  (identity numbers travel in JSON bodies, never URLs), and KYC failure logs contain
  only user id and status. Payout provider errors are summarized
  (`paystack_status_<code>`, `provider_timeout`, `provider_error`) instead of
  logging raw provider messages that may contain account data.

Verified:

- No secrets in the repository; `.env` is gitignored; `.env.example` contains
  placeholders only.
- All SQL is parameterized; dynamic SQL is limited to static column lists and a
  test-only quoted table name.
- Access logs record path (never query strings), status, duration and request id.
- Audit log table is append-only.
- CORS uses an explicit allow-list; security headers are set; request bodies are
  size-limited; JSON decoding rejects unknown fields.

Open/accepted:

- In-memory rate limiter (not shared across replicas).
- An idempotency key stuck `in_progress` after a crash blocks that key until its
  24-hour expiry (returns 409).
- JWT access tokens cannot be revoked before expiry (15-minute window).

## 12. Incomplete features and unverified integrations

Honest status – **no live sandbox request has succeeded in this environment**:

| Integration | State |
|---|---|
| Paystack API (client, webhooks, transfers) | Implemented and tested against a fake HTTP server only. Live sandbox not verified. |
| Paystack dedicated virtual accounts | Implemented; bank availability depends on the account and is unverified. |
| Paystack transfer OTP flow | Not implemented; a pending/OTP transfer stays `processing` for reconciliation. |
| Bytid NIN/BVN + face match + liveness | Implemented against the documented API (`https://api.bytid.com/v1`) and tested against a fake implementing Bytid's sandbox determinism; live sandbox not verified (no key in this environment). |
| Bytid webhook signature scheme | Implemented exactly as documented (`t=…,v1=…` HMAC-SHA256 over `<t>.<raw body>`, 5-minute window) and unit/integration tested; live delivery to a public URL not verified. |
| Bytid liveness | Hosted sessions created via `POST /v1/kyc/liveness/sessions`; result by webhook, polling, or sandbox simulate. KYC verification-link flow (`POST /kyc/requests`) is implemented in the client but has no PaySplit endpoint. |
| Email (SMTP/Resend) | Implemented; only the log sender and Mailpit-compatible SMTP path are exercised locally. Live delivery unverified. |
| Missed salary webhook reconciliation | Not implemented (no polling of Paystack transactions); a missed `charge.success` would not be recovered automatically. Payout reconciliation is implemented. |
| Provider fees | Ledger accounts exist, but fees are not posted in the payout flow. |
| `wallets.reserved_balance` | Unused; in-flight payouts are represented by `LIABILITY:PAYOUT_PAYABLE`. |

## 13. External credentials required

- `PAYSTACK_SECRET_KEY` (test mode) and `PAYSTACK_WEBHOOK_SECRET`
- `BYTID_API_KEY` (`uvk_test_…`/`uvk_live_…`), `BYTID_BASE_URL`, `BYTID_WEBHOOK_SECRET` (`whsec_…`)
- `RESEND_API_KEY` or SMTP credentials for real email
- A Render (or other hosting) account and PostgreSQL instance for deployment

## 14. Deployment requirements

- Docker images must be built on a host with a working Docker daemon (the daemon
  was inaccessible here).
- Render blueprint is ready (`render.yaml`); secrets must be entered in the
  dashboard; webhook URLs must be registered with Paystack and Bytid.
- TLS termination, restricted CORS origins and production secrets are required.

## 15. Remaining blockers

1. Live Paystack sandbox verification (credentials/account access).
2. Live Bytid sandbox verification and webhook delivery to a public URL (needs a `uvk_test_…` key and deployment).
3. Real email delivery verification.
4. Live deployment and public API URL verification – **not done**. No live API
   URL has been checked, so deployment must not be reported as complete.
5. Optional product decisions: missed-deposit reconciliation, transfer OTP flow,
   fee accounting.

## 16. Overall status

- Locally resolvable issues: **all fixed**.
- Build, vet, staticcheck, formatting: **clean**.
- Full test suite and race detector: **passing**.
- Fresh-database migration and rollback/reapply: **passing**.
- API and worker process startup: **passing**.
- OpenAPI/Postman consistency: **passing**.
- Externally blocked and undeployed items are listed above and are not claimed
  as tested or deployed.

## 17. Addendum (2026-12-05): KYC provider migration Dojah → Bytid

After the audit above, the KYC provider was migrated from Dojah to Bytid
(`docs/KYC_PROVIDER_MIGRATION.md`). Verified in this environment:

| Command | Result |
|---|---|
| `go fmt ./...` | **PASS** |
| `go vet ./...` | **PASS** |
| `go build ./...` | **PASS** |
| `go test ./... -count=1` | **PASS** – all packages (`tests` ok 37.6s) |
| `go test -race ./... -count=1` | **PASS** – all packages (`tests` ok 89.9s) |
| OpenAPI ↔ router match (`TestOpenAPIMatchesRouter`) | **PASS** |

Migration facts: Bytid client + `kyc.Provider` interface
(`internal/kyc/bytid.go`), preserved `POST /v1/kyc/{nin,bvn}` and
`GET /v1/kyc/status` contracts, additive face-match/liveness routes, webhook
moved to `POST /v1/webhooks/bytid` with Bytid's documented
`t=…,v1=…` HMAC-SHA256 verification (5-minute window, event-id dedupe),
forward migration `00003_kyc_provider_bytid.sql` (provider default `bytid`
plus provider-verification/face/liveness outcome columns; no data touched),
and `DOJAH_*` variables removed from `.env`/`.env.example`/`render.yaml`.
Unchanged and still passing: auth, ledger, splits, payouts, Paystack,
scheduling, migrations rollback/reapply, and KYC tier/payout restrictions.

Still **not verified**: no authenticated live Bytid sandbox request was made
(the owner must supply a free `uvk_test_…` key and webhook secret; see
`docs/KYC_PROVIDER_MIGRATION.md` §7/§11). Live webhook delivery to a public
URL likewise remains unverified. Nothing was committed or pushed.
