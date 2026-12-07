# PaySplit — Plain-English Pseudocode

This document describes **what the PaySplit implementation actually does**,
step by step, in plain English. Every block mirrors a real function (named in the heading or a
comment), every guard, error, and "fail closed" rule is written where the
code puts it, and nothing is described that the code does not do.

- Source of truth: `cmd/`, `internal/`, `migrations/` in this repository
  (Go 1.26, chi router, PostgreSQL 16, goose migrations 00001–00016).
- Companion documents: [`ARCHITECTURE.md`](ARCHITECTURE.md) (diagrams and
  rationale), [`openapi.yaml`](openapi.yaml) (wire contract),
  [`../README.md`](../README.md) (setup and operations).

## How to read this document

- `IF condition THEN error E` means "return error E and stop this flow"
  (the HTTP status/code next to it is what the API returns).
- **Fail closed** means: when evidence is missing, ambiguous, or unreadable,
  the flow stops and no money moves. This phrase appears often; it is the
  codebase's central safety rule.
- Money is always an integer number of **kobo** (1 NGN = 100 kobo). There is
  no floating point anywhere in money paths.
- Words like *provider* mean an external payment/KYC company (Paystack,
  Monnify, Bytid). PaySplit never trusts a client's claim about a provider
  outcome; it only trusts a provider response it fetched or verified itself.
- Each section ends with the Go files it transliterates.

## System map

```
Client ──HTTPS + JWT──► API process (cmd/api)
                          │  writes/reads
                          ▼
                        PostgreSQL 16 ── ledger, wallets, intents, jobs,
                          ▲              webhooks, rate limits, breakers,
                          │              alerts, provenance (single DB)
Worker process (cmd/worker) ┘  claims jobs, runs scheduler/reconciliation/loops
API/Worker ──► Paystack (primary)   ── signed webhooks ──► API
API/Worker ──► Monnify (secondary)  ── signed webhooks ──► API
API/Worker ──► Bytid KYC            ── signed webhooks ──► API
API/Worker ──► Email: log | SMTP | Resend
```

Two processes, one composition root (`internal/app.New` wires every service
for both). The API serves HTTP; the worker runs the durable job queue, the
salary scheduler, deposit/payout reconciliation, reversal checks, provider
health probes, notification delivery, and the alert evaluator. All state
that matters lives in PostgreSQL — there is no Redis and no in-memory money
state (small in-process caches exist only for bank lists and health reads).

## Global invariants (true everywhere in the code)

1. **Ledger balance.** Every money movement is a balanced double-entry
   posting (total debits = total credits), at least 2 postings, each account
   at most once per transaction, and no account may end negative. Ledger
   rows are append-only; corrections are reversal transactions.
2. **Integer kobo.** Amounts are `int64` kobo; percentages are basis points
   (10000 bps = 100%) floored to the kobo; the residue stays with the owner.
3. **No double submission.** A provider transfer is submitted at most once
   per payment attempt; an uncertain outcome stays `unknown` with funds
   reserved until the provider gives an authoritative answer.
4. **Verified evidence only.** Deposits are credited only from provider
   evidence PaySplit verified itself (webhook signature + server-side
   re-check, or transaction listing). Client claims never credit a wallet.
5. **Owner confirmation gates automation.** Automatic/scheduled distribution
   spends only deposits the owner confirmed as salary and only the
   *identified, unconsumed* portion tracked by provenance accounting.
6. **Owner scoping.** Every user query is filtered by the caller; another
   user's resource looks like it does not exist (404, never 403-leaking).
7. **Idempotency.** Money-moving POSTs require an `Idempotency-Key`; the
   stored first response is replayed for a same-request retry.
8. **Failover only on proof.** Automatic cross-provider failover requires a
   proven pre-submission rejection — never an ambiguous outcome.

## Endpoint inventory (74 paths; parity with `docs/openapi.yaml` is test-asserted)

| Operations | Path |
|---|---|
| GET | `/healthz`, `/readyz` |
| POST | `/v1/auth/register`, `/v1/auth/login`, `/v1/auth/refresh`, `/v1/auth/logout`, `/v1/auth/verify-email`, `/v1/auth/resend-verification`, `/v1/auth/forgot-password`, `/v1/auth/reset-password` |
| GET, PATCH | `/v1/users/me` |
| GET | `/v1/kyc/status` |
| POST | `/v1/kyc/nin`, `/v1/kyc/bvn`, `/v1/kyc/nin/face-match`, `/v1/kyc/bvn/face-match`, `/v1/kyc/liveness/sessions`, `/v1/kyc/liveness/{id}/simulate` |
| GET | `/v1/kyc/liveness/{id}` |
| GET | `/v1/wallets`, `/v1/wallets/{walletID}`, `/v1/wallets/{walletID}/transactions`, `/v1/wallets/{walletID}/statement`, `/v1/wallets/{walletID}/receipts/{entryID}` |
| GET | `/v1/banks` |
| GET, POST | `/v1/beneficiaries` |
| POST | `/v1/beneficiaries/resolve` |
| GET, PATCH, DELETE | `/v1/beneficiaries/{id}` |
| GET, POST | `/v1/split-rules` |
| PATCH, DELETE | `/v1/split-rules/{id}` |
| POST | `/v1/split-rules/{id}/activate`, `/v1/split-rules/{id}/deactivate` |
| POST | `/v1/splits/preview`, `/v1/splits/execute` |
| GET | `/v1/splits/executions`, `/v1/splits/executions/{id}` |
| GET | `/v1/payouts`, `/v1/payouts/{id}` |
| POST | `/v1/payouts/{id}/retry` |
| GET, POST | `/v1/schedules` |
| PATCH, DELETE | `/v1/schedules/{id}` |
| GET, POST | `/v1/payments/virtual-account` |
| POST | `/v1/webhooks/paystack`, `/v1/webhooks/monnify`, `/v1/webhooks/bytid` |
| GET | `/v1/admin/ledger/reconciliation`, `/v1/admin/providers`, `/v1/admin/jobs`, `/v1/admin/webhooks`, `/v1/admin/discrepancies`, `/v1/admin/routing/status`, `/v1/admin/routing/decisions`, `/v1/admin/routing/decisions/{id}`, `/v1/admin/routing/failovers`, `/v1/admin/routing/queued-payouts`, `/v1/admin/routing/unresolved`, `/v1/admin/health`, `/v1/admin/alerts`, `/v1/admin/salary-identification/status` |
| POST | `/v1/admin/jobs/{id}/requeue`, `/v1/admin/webhooks/{id}/replay`, `/v1/admin/discrepancies/{id}/resolve`, `/v1/admin/routing/providers/{provider}/disable`, `/v1/admin/routing/providers/{provider}/enable`, `/v1/admin/routing/providers/{provider}/verify`, `/v1/admin/routing/funding-snapshots`, `/v1/admin/alerts/{id}/resolve` |
| PUT | `/v1/admin/salary-identification/suspension` |
| GET, POST | `/v1/payroll-sources` |
| PATCH, DELETE | `/v1/payroll-sources/{id}` |
| GET | `/v1/salary-deposits`, `/v1/salary-deposits/{id}` |
| POST | `/v1/salary-deposits/{id}/confirm-salary`, `/v1/salary-deposits/{id}/confirm-non-salary` |

Conventions for all of the above: errors are
`{"error":{"code":…, "message":…}}`; lists accept bounded `?limit=&offset=`;
`/v1/admin/*` requires an admin-role account; tier limits are enforced
server-side regardless of client claims.

---

## 1. Platform: database, transactions, migrations

*Transliterates `internal/database/{db,sql}.go`, `migrations/*.sql`.*

### 1.1 Open the pool (`database.Open`)

```
parse the pgxpool config from DATABASE_URL
MaxConns/MinConns = config values; MaxConnLifetime=1h; MaxConnIdleTime=15m
HealthCheckPeriod=30s; statement_timeout = DB_STATEMENT_TIMEOUT (default 30s)
create pool; Ping with 10s timeout — on failure close the pool and stop
```

Every repository takes a `Querier` (Exec/Query/QueryRow), satisfied by both
the pool and an open transaction, so domain code can join the caller's
transaction or run standalone with the same code.

### 1.2 Run work in a transaction (`database.WithTx`, `RetryTx`)

```
WITH_TX(fn):
  tx = begin()
  IF fn panics: rollback; re-panic
  err = fn(tx)
  IF err != nil: rollback (wrap error if rollback also fails); return err
  ELSE commit; return its result

RETRY_TX(fn, maxAttempts=3):
  FOR attempt = 1..maxAttempts:
    err = WITH_TX(fn)          // the WHOLE transaction re-runs; prior attempt rolled back
    IF err == nil: return nil
    IF err is not retryable OR last attempt: return err
    sleep (25ms << attempt) + 0..20ms jitter, unless ctx is done
retryable = serialization_failure (40001) | deadlock (40P01) | lock_not_available (55P03)
```

Contract: only transient transaction conflicts are retried, and `fn` must be
safe to re-run — callers never wrap ambiguous external (provider) calls in
this retry. Error mapping used across the codebase: no-rows → `ErrNotFound`;
unique-violation and foreign-key-violation → `ErrConflict`;
serialization/deadlock → `ErrConflict` marked retryable.

### 1.3 Migrations at startup (`database.Migrate`)

```
IF AUTO_MIGRATE:
  open a dedicated SQL connection
  SELECT pg_advisory_lock("PAYSPLIT")        // one starter at a time, across all processes
  goose.Up(embedded migrations 00001..00015);  unlock in a defer
```

API and worker may start together; the second blocks on the lock until the
first finishes migrating, then runs zero pending migrations. Reading the
current version (admin health) does not take the lock.

### 1.4 Schema (migrations 00001–00016, in order)

| # | Adds | Key rules |
|---|---|---|
| 00001 core | `users`, `auth_refresh_tokens`, `auth_one_time_tokens`, `kyc_verifications`, `virtual_accounts`, `wallets`, `ledger_accounts`, `ledger_transactions`, `ledger_entries`, `beneficiaries`, `split_rules`, `salary_deposits`, `split_executions`, `split_allocations`, `payouts`, `salary_schedules`, `jobs`, `webhook_events`, `notifications`, `audit_logs`, `idempotency_keys` | all money integer kobo; email unique (case-insensitive); wallet balances ≥ 0; ledger transaction reference unique; split execution `allocated + remainder = incoming`; deposit unique per (provider, provider reference); one active beneficiary per (user, bank, account) |
| 00002 immutability | triggers on `ledger_entries`, `ledger_transactions`, `audit_logs` | UPDATE/DELETE on posted rows raises an error — corrections are reversals only |
| 00003 Bytid KYC | provider-neutral outcome columns (`provider_verification_id`, `face_match_status`, `liveness_status`) | old provider rows preserved |
| 00004 payment intents | `payment_intents`, `payment_attempts`, `payment_intent_events` (immutable) | one intent per payout; one active attempt per intent at a time |
| 00005 resilience | `jobs` lease/heartbeat/fencing columns, `job_events` (immutable), webhook payload/attempts/job link, `reconciliation_cursors`, `reconciliation_runs`, `financial_discrepancies`, `discrepancy_events` (immutable) | discrepancy unique per (kind, entity, entity id) |
| 00006 multi-provider | `virtual_accounts.provider_account_reference` (e.g. Monnify accountReference) | unique per (provider, reference) where present |
| 00007 routing | `routing_decisions` (immutable), `provider_funding_snapshots`, `provider_funding_reservations` (one active per attempt), `provider_routing_status`, `beneficiary_provider_mappings`; attempt state gains `rejected_before_submission` | funding can be reserved for at most one attempt |
| 00008 mapping provenance | mappings gain `verification_method`, `verified_at` | records *how* a mapping was verified |
| 00009 verification evidence | `provider_verification_evidence` (immutable) | environment + capability + method + result + evidence reference all required — a bare "verified" flag authorizes nothing |
| 00010 KYC identity binding | `identifier_fingerprint` + verified name/DOB snapshot on `kyc_verifications` | partial unique: one *verified* fingerprint per (provider, id type) |
| 00011 distributed state | `rate_limit_buckets`, `circuit_breaker_state` | rate limits and breakers shared across instances via PostgreSQL |
| 00012 ops alerts | `operational_alerts` | partial unique: one OPEN alert per (kind, entity) — repeats bump a counter |
| 00013 salary identification | `payroll_sources`, `user_provenance_balances`, `provenance_entries`, `deposit_classification_events`; deposits gain classification/sender/identified/consumed columns; schedules gain `allow_partial_distribution`, `payroll_source_id` | conservative backfill: existing wallet balance becomes *unconfirmed*, identified = 0 |
| 00014 notification dedupe | `notifications.dedupe_key` | partial unique where not null |
| 00015 suspension & reversals | `system_controls` (seeded `auto_distribution_suspended=false`); deposits gain reversal-check progress columns | the durable, cross-instance kill-switch |
| 00016 fingerprint-form sets (Stage A, B17) | `payroll_sources.sender_fingerprints text[]` + `salary_deposits.sender_fingerprints text[]`, backfilled with the singleton stored fingerprint; GIN indexes | cross-version payroll-source uniqueness: creation/reactivation check form-set overlap transactionally under a per-user lock; no rows deleted/merged/reassigned |

---

## 2. HTTP platform: middleware, errors, idempotency, rate limits

*Transliterates `internal/httpx/httpx.go`, `internal/middleware/*`,
`internal/logging/logging.go`, router construction in `internal/app/app.go`.*

### 2.1 Request lifecycle (outermost first)

```
RequestID → Recover → AccessLog → SecurityHeaders → CORS → LimitBody(1 MiB)
  → route-group middleware → handler → (404 not_found | 405 method_not_allowed)
```

- **RequestID:** reuse the caller's `X-Request-ID` if ≤128 chars, else mint a
  UUID; echoed in the response header, the access log line, and the audit row.
- **Recover:** a panic is logged with stack and answered with a generic
  500 `internal_error` (no internals leak).
- **AccessLog:** one `http_request` line per request: method, path, status,
  duration, request id, client IP. Bodies and secrets are never logged.
- **SecurityHeaders:** `nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **CORS:** strict allow-list. An exactly-matching `Origin` gets credentials
  + the standard headers; *any* `OPTIONS` request short-circuits to 204,
  even from a disallowed origin. Non-matching origins simply get no CORS
  headers and proceed.
- **LimitBody:** `Content-Length` over 1 MiB → 413 `payload_too_large`;
  handlers additionally decode with a 1 MiB cap, unknown JSON fields
  rejected, exactly one JSON object required (trailing data → error).
- **ClientIP:** taken from the socket address only (forwarded headers are
  *not* trusted); IPv6 zone stripped. This is what rate limiting and audit
  rows record.

Route groups under `/v1`, in order:

1. **Public auth** (`/auth/*`): DB rate limiter → handlers.
2. **Webhooks** (`/webhooks/*`): DB rate limiter → signature-verified
   handlers. Monnify's handler exists only when Monnify is configured.
3. **Authenticated** (everything else): `Authenticate` → DB rate limiter
   (keys by `user:<id>` once a principal exists) → audit middleware →
   handlers. An inner subgroup adds `RequireRole("admin")` for `/admin/*`.

`/healthz` returns `{"status":"ok"}`; `/readyz` pings the database with a
3-second timeout (503 `not_ready` otherwise). Both pass the global
middleware but no auth.

Logging: `development` → human-readable text on stdout; every other
environment → JSON lines. Level from `LOG_LEVEL` (debug/warn/error, else info).

### 2.2 Errors and pagination

Every handler error is the envelope
`{"error":{"code":"…","message":"…","details":{…}?}}`; validation failures
return 422 `validation_failed` with per-field `details`. Messages in the
envelope are always safe to expose — internal/provider messages are logged
(or dropped), never forwarded. `?limit=&offset=` parsing silently clamps:
non-positive/invalid `limit` → the endpoint's default (usually 50, max 200);
invalid `offset` → 0.

### 2.3 Authentication middleware (`middleware.Authenticate`, `RequireRole`)

```
token = Authorization header after "Bearer " (scheme case-insensitive,
        trimmed, non-empty) — else 401 unauthenticated
claims = parse token (HS256 only, signature+issuer+audience verified,
         expiry required, 30s leeway, typ must be "access") — else 401
principal = { user_id: claims.sub (must parse as UUID), role: claims.role }
store principal in the request context
RequireRole(r): IF no principal OR principal.role != r → 403 forbidden
```

Note the deliberate design: authentication does **no database lookup** —
role is read from the token claim. (KYC tier, by contrast, is re-read from
the database at point of use; see §5.8.)

### 2.4 Idempotency (`middleware.Handle`) — on `POST /splits/execute`, `POST /payouts/{id}/retry`, `POST /payments/virtual-account`

```
IF no authenticated user → 401
key = Idempotency-Key header, trimmed; IF empty or >255 chars → 400 idempotency_key_required
read the whole body (≤1 MiB) and put it back for the handler
requestHash = sha256(method + " " + path + " " + body)
delete this user's expired keys                     // lazy expiry, errors ignored
INSERT (user, key, method, path, hash) ON CONFLICT (user, key) DO NOTHING
IF the key already existed:
    IF stored method/path/hash differ → 422 idempotency_key_reuse
    IF stored status != completed → 409 idempotency_in_progress
    ELSE replay the stored status+body with header Idempotency-Replayed: true; STOP
ELSE (new key):
    run the handler, capturing its status and body
    IF status >= 500: DELETE the key row            // client may retry with the same key
    ELSE store status + JSON body as completed      // 24h expiry
```

### 2.5 Rate limiting (PostgreSQL-backed, shared across instances)

```
key = "user:<id>" if authenticated, else client IP
window = clamp(burst/rate, 1s, 60s)                 // defaults 20 rps / burst 40 → 2s window
atomically increment (key, window_start) in rate_limit_buckets; clear stale windows for the key
IF count > burst → 429 rate_limited with Retry-After: 1
IF the store errors → 503 rate_limiter_unavailable  // fail closed
```

Over-limit requests still increment the counter. (An older in-memory limiter
exists in the codebase but is not wired; production always uses the DB one.)

---

## 3. Configuration (`internal/config/config.go: Load / validate`)

```
loadDotEnv(): read ./.env if present; set only variables not already in the
  environment (real env wins); strip "export " and matching quotes; a missing
  file is fine. Unparseable numbers/booleans/durations fall back silently.
```

Essential defaults (full commented list in `.env.example`):
`APP_ENV=development`, `HTTP_ADDR=:8080`, `AUTO_MIGRATE=true`,
`ACCESS_TOKEN_TTL=15m`, `REFRESH_TOKEN_TTL=720h`, `PASSWORD_MIN_LENGTH=10`,
`EMAIL_VERIFICATION_REQUIRED=false`, `PAYMENT_PROVIDER=paystack`,
`KYC_PROVIDER=bytid` (the only accepted value), `EMAIL_PROVIDER=log`,
`RATE_LIMIT_RPS=20`, `RATE_LIMIT_BURST=40`, `WORKER_CONCURRENCY=4`,
`WORKER_POLL_INTERVAL=1s`, `WORKER_LEASE_DURATION=1m`,
`WORKER_HEARTBEAT_INTERVAL=20s`, `JOB_MAX_ATTEMPTS=5`,
`SCHEDULER_INTERVAL=30s`, `RECONCILIATION_INTERVAL=5m`,
`DEPOSIT_RECONCILE_INTERVAL=10m`, `PROVIDER_REQUEST_TIMEOUT=20s`,
breaker 5 failures / 2 successes / 30s recovery / 1 half-open probe,
provider retries 3 attempts (500ms→10s backoff, 30s total, budget 10),
health probe every 2m with 10s timeout and 60s cache,
`ROUTING_AUTO_FAILOVER_ENABLED=false`, secondary priority 100,
max failover attempts 1, funding freshness 10m, decision timeout 5s,
failback stable period 2m, `ROUTING_MONNIFY_TRANSFER_ENABLED=false`,
`ROUTING_MONNIFY_VERIFIED=false`, `MONNIFY_MFA_ENABLED=true`.

Derived flags: Paystack enabled iff its secret key is set (webhook secret
falls back to the API secret); Monnify enabled iff API key + secret key +
contract code are all set; Bytid enabled iff its API key is set.

**Production validation fails fast** (all problems collected, startup
aborts): `DATABASE_URL` required; `JWT_SECRET` ≥32 chars;
`REFRESH_TOKEN_PEPPER` ≥16; `PASSWORD_MIN_LENGTH` ≥8; `BASE_URL` must be
https; the `log` email sender is forbidden; both HMAC keys ≥32 chars;
Bytid key must start `uvk_test_`/`uvk_live_`; Monnify/routing/worker values
must be sane (e.g. auto-failover requires verification to be required, and
is refused with sandbox-only routing in production).

KYC tier limits (kobo, product policy — not regulatory limits) default to:
tier 0 = receive-only (payout limits 0); tier 1 payout 5,000,000/txn,
20,000,000/day, deposits 50,000,000/day; tier 2 ×10; tier 3 ×100.

---

## 4. Auth, sessions, and profile

*Transliterates `internal/auth/*`, `internal/user/*`, `internal/middleware/auth.go`.*

### 4.1 Token and password primitives (`auth/tokens.go`, `auth/password.go`)

```
password hash = Argon2id (64 MiB memory, 3 iterations, 2 threads, 16-byte salt,
  32-byte key) stored as a PHC string; verify recomputes and compares in
  constant time; malformed stored hash → false
access token = HS256 JWT {sub=user id, role, typ:"access", jti, iat=nbf=now,
  exp=now+ACCESS_TOKEN_TTL} signed with JWT_SECRET; issuer/audience checked;
  algorithm pinned to HS256; 30s leeway
refresh token = 32 random bytes (shown to the client once);
  stored = base64url(sha256(REFRESH_TOKEN_PEPPER ‖ raw))
one-time token (email verify / password reset) = 32 random bytes;
  stored = base64url(sha256(raw))          // deliberately no pepper
```

### 4.2 Register — `POST /v1/auth/register`

```
handler: email, password, first_name required (422 field errors otherwise)
email = lower(trim(email)); IF it does not parse as an address with "@" → 422 invalid_email
IF len(password) < PASSWORD_MIN_LENGTH (default 10) → 422 weak_password
hash the password (Argon2id)
IN ONE TRANSACTION:
  INSERT user (lowercased email, trimmed names) — duplicate email → 409 email_taken
  provision collection + savings wallets (§6)     // failure rolls back the whole signup
  INSERT one-time token (purpose=email_verification, expires now+24h)
after commit: send the verification email (failure is logged only — the
  account still exists and 201 is returned with the user; the password
  hash is never serialized)
```

### 4.3 Login — `POST /v1/auth/login`

```
user = user by email (case-insensitive)
IF lookup fails for ANY reason: verify the password against a dummy hash
  (timing equalizer so attackers cannot tell "no such email" from "wrong
  password"), then → 401 invalid credentials
IF password does not verify → 401 invalid credentials
IF user.status != active → 403 account inactive
IF EMAIL_VERIFICATION_REQUIRED AND email not verified → 403 email not verified
access token = new JWT; refresh token = new opaque token in a NEW family
INSERT refresh-token row {user, family, peppered hash, expires now+REFRESH_TTL,
  user-agent (truncated), client IP}
return {access_token, refresh_token, token_type:"Bearer", expires_in, user}
```

### 4.4 Refresh rotation and replay defense — `POST /v1/auth/refresh`

```
hash = peppered hash of the presented token
IN ONE TRANSACTION (token row locked FOR UPDATE):
  row = token by hash; IF not found → 400 invalid_token
  IF row.revoked_at is set:                       // an already-rotated token was replayed
      REVOKE THE WHOLE FAMILY (every token in it); commit; → 400 invalid_token
  IF now > row.expires_at → 400 invalid_token
  user = load user; IF missing or status != active → 400 invalid_token
  mint new access token + new refresh token in the SAME family
  mark the old token revoked, replaced_by = new token id
return the fresh pair
```

### 4.5 Logout — `POST /v1/auth/logout`

```
IN ONE TRANSACTION: load token by hash (locked)
  IF unknown → succeed silently (idempotent)
  ELSE revoke the whole family (even if this token was already revoked/expired)
→ 204
```

### 4.6 Email verification, resend, password reset

- **Verify email** (`POST /v1/auth/verify-email`): consume the one-time token
  (purpose `email_verification`, locked row; missing/used/expired → 400
  invalid_token) and set `email_verified_at` in the same transaction.
- **Resend verification** (`POST /v1/auth/resend-verification`): always 202
  with the same "if the account exists…" message. Internally: unknown email
  or already-verified → do nothing; otherwise mint a fresh 24h token and
  send. Previously issued tokens are *not* invalidated.
- **Forgot password** (`POST /v1/auth/forgot-password`): always the same
  202. Internally: unknown email → nothing; else mint a 1h reset token and
  send (send failure logged only). Old reset tokens are not invalidated.
- **Reset password** (`POST /v1/auth/reset-password`): check the new
  password length *before* consuming the token (422 weak_password); then in
  one transaction consume the token, update the password hash, and revoke
  **all** of the user's refresh-token families. 200 "please sign in again" —
  note already-issued access JWTs are stateless and simply expire.

Error mapping for all auth endpoints: email taken → 409; bad credentials →
401; unverified/inactive → 403; invalid token → 400; weak password/bad
email → 422.

### 4.7 Profile — `GET/PATCH /v1/users/me`

```
GET: load caller by token subject; missing → 404 user_not_found
PATCH: load current user first (omitted fields keep their values)
  first_name: if present, trimmed, 1..100 chars
  last_name:  if present, trimmed, ≤100 chars (empty allowed)
  phone:      if present, trimmed; non-empty must be 7..20 chars; "" clears to NULL
  any violation → 422 with field details
  nameChanged = first/last differ from stored values
  needsReset  = nameChanged AND (kyc_tier > 0 OR kyc_status == verified)
  IN ONE TRANSACTION:
    update profile fields
    IF needsReset:   // the KYC-verified name no longer matches the profile
        kyc_status="not_started", kyc_tier=0
        revoke all the user's refresh tokens (forced re-login)
        audit "kyc_revoked_profile_name_change"
    ELSE IF nameChanged: audit "profile_name_changed_pre_kyc"
  Balances and ledger entries are untouched; email/role/status cannot be
  changed here.
```

### 4.8 Audit middleware (`internal/audit`)

After the handler runs (authenticated group only), every non-GET/HEAD/
OPTIONS request appends one `audit_logs` row: actor id, action
(`"<METHOD> <path>"`), entity (second path segment), status, request id,
client IP, user agent. Bodies are never captured; a failed audit write is
logged and never changes the already-sent response. Public auth and webhook
routes are outside this middleware.

---

## 5. KYC: identity verification, liveness, tiers

*Transliterates `internal/kyc/{service,bytid,fingerprint,models,handler}.go`.*

KYC has exactly one provider, **Bytid**. Statuses are
`pending|verified|rejected|failed`. Raw BVN/NIN values are **never stored or
logged** — only a masked form (`****` + last 4) and a keyed HMAC fingerprint.

### 5.1 Identity fingerprints (`kyc/fingerprint.go`)

```
ParseIdentityKeys(version, key, previousKeys "vN:<material>,…"):
  a key counts as configured iff it hex-decodes (≥32 chars) or is ≥16 raw bytes;
  malformed/short entries are silently skipped
Fingerprints(idType, raw):
  digits = raw with non-digits stripped; IF no digits or no keys → none
  FOR each key version (current first, then previous newest→oldest):
      "<version>:" + hex(HMAC-SHA256(key, "paysplit-kyc-identity-v1:<idType>:<digits>"))
BoundIdentityOwner(idType, raw):   // used before money provisioning
  IF no fingerprints → error not_configured
  ELSE find the owner of any verified attempt carrying any of these fingerprints
```

### 5.2 Submitting BVN/NIN (with optional face match)

Endpoints: `POST /v1/kyc/bvn`, `POST /v1/kyc/nin` (demographics only), and
`…/bvn/face-match`, `…/nin/face-match` (face evidence required). All share
one flow; face-match routes set `requireFace=true`.

```
trim identifier/names/DOB/liveness id (selfie image passed through)
PRE-CHECKS (fail closed → 422 invalid_identifier):
  identifier is exactly 11 digits
  BVN: first_name and last_name non-empty     (NIN demographics are optional)
  NOT both selfie_image and liveness_session_id supplied
  selfie_image ≤ 12 MiB encoded
  requireFace AND neither selfie nor liveness session supplied → error
IF Bytid is not configured (no API key) → 503 not_configured
fingerprints = Fingerprints(...); IF none → 503 (BEFORE any provider call:
  no fingerprint key ⇒ no tier-awarding verification, ever)
user = load caller
IF a liveness_session_id was supplied:
    CLAIM it now, atomically: mark the session consumed in the same UPDATE
    that requires it verified, owned by this user, and not yet consumed
    IF the claim fails → 422 invalid_liveness
    // the session is burned even if the provider check below later fails
INSERT kyc_verifications row {provider:bytid, id_type, masked identifier,
  status:pending, metadata:{face_match?, liveness_session_used?},
  identifier_fingerprint: fingerprints[0]}
reference = "paysplit-" + attempt id; store it as the provider reference
DUPLICATE PRE-CHECK: IF any fingerprint belongs to a verified attempt of a
  DIFFERENT user → finalize this attempt as rejected; return the generic
  422 verification_rejected (indistinguishable from a demographic mismatch)
  (a database error here is ignored and the flow continues)
result = provider call (30s timeout), dispatched by shape:
  face + NIN → VerifyNINFaceMatch    face + BVN → VerifyBVNFaceMatch
  NIN → VerifyNIN                    BVN → VerifyBVN
ON provider error: recordFailure (below)
ON provider result: applyIdentity (below)
```

**Failure recording:** a provider error code of `validation_error` or
`liveness_not_usable` finalizes the attempt as `rejected`; everything else
as `failed` (retryable). Finalizing only ever transitions a `pending` row
(0 rows updated → conflict, which prevents double-finalize and
double-notify). If the user's tier is still 0, their KYC status is also set
to `rejected`; an existing tier > 0 is preserved. Provider error messages
are never surfaced or logged (they may echo identity data). HTTP mapping:
rejected → 422, failed → 502, not configured → 503.

### 5.3 Interpreting the provider result (`mapOutcome`, `applyIdentity`) — fail closed

```
livenessPassed = face_match present AND liveness=="passed" AND status=="matched"
                 (a bare selfie reports liveness "not_checked" → false)
IF any field_matches value is explicitly false → rejected
IF duplicate_check status is non-empty and != "clear" → rejected
provider status: "verified" → continue; "not_found" → rejected;
                 "failed" or anything else/unknown → failed
IF face evidence was required:
    no face_match at all → failed
    "matched" → success (carrying livenessPassed)
    "not_matched" → rejected
    anything else (incl. "unavailable") → failed
```

On success, **before any tier is awarded**:

```
IF provider id or face_match present: store provider outcome
    (provider_verification_id, face_match_status, liveness_status)
re-read the user (on read error, keep the previously loaded copy)
authoritativeMismatch check — ALL must hold, else reject generically:
    authoritative first/last name must exist (derived from full_name tokens
      if needed) and must equal the profile name AND any submitted name,
      compared normalized (lowercase, [a-z0-9 ] only, whitespace collapsed;
      no fuzzy/diminutive matching — a documented limitation)
    authoritative DOB: if the provider returns one it must parse
      (tried as 2006-01-02, 02-Jan-2006, 2-Jan-2006, 2006/01/02, 02/01/2006,
      02.01.2006) and equal any submitted DOB; submitted DOB with NO
      authoritative DOB → reject
fingerprint ownership re-check: IF the primary fingerprint is verified-owned
  by a different user → reject; IF owned by THIS user → clear this attempt's
  fingerprint (so finalizing cannot trip the verified-fingerprint unique index)
store the authoritative demographics snapshot (verified first/last/DOB)
tier = tierForOutcome (below)
IN ONE TRANSACTION: finalize attempt as verified with the tier; update the
  user's kyc_status/kyc_tier; (a finalize conflict re-reads the stored
  outcome and returns it instead of double-awarding)
send the KYC-status notification (failure logged only)
```

### 5.4 Tier assignment

```
tierFor(idType, existing):
  nin|bvn → max(existing, 1)            // demographics alone ceiling at tier 1
  liveness → existing ≥2 ? 3 : existing
  else → existing
tierForOutcome: start from tierFor; IF livenessPassed:
  BVN → max(tier,2), then the liveness upgrade makes it 3
  NIN → max(tier,2)                     // NIN never reaches tier 3
  (a selfie-only face match keeps the tier-1 ceiling)
```

Consequence: demographic verification awards **Tier 1 only** and grants no
money privileges by itself; collection-account provisioning and payouts
require the liveness-backed ownership tier (≥2), enforced at point of use.

### 5.5 Liveness sessions

```
POST /v1/kyc/liveness/sessions:
  redirect_url must be https (any host) or http to a loopback host → else 422
  IF Bytid unconfigured → 503
  INSERT attempt {id_type:liveness, status:pending, no fingerprint}; reference = paysplit-<id>
  provider CreateLivenessSession (30s); ON error recordFailure
  store provider session id + status; return 201 {verification, liveness_session_id, url, status, expires_at}
GET /v1/kyc/liveness/{local attempt id}:
  load attempt (must belong to caller and be id_type=liveness)
  IF local status is not pending → return stored state, no provider call
  ELSE provider GetLivenessSession; store outcome; apply result (conflict → return stored state)
POST /v1/kyc/liveness/{id}/simulate:   // sandbox only
  outcome must be passed|failed|expired (checked first)
  same load/pending logic; the Bytid client refuses non-sandbox keys (→ 503 here)
applyLivenessResult(status):
  "passed"  → finalize verified; tier = tierFor(liveness) (only upgrades ≥2 to 3);
              user kyc fields updated; notification sent
  "failed"  → finalize rejected ("liveness check was not passed")
  "expired" → finalize failed ("session expired")
  anything else → leave pending — never guess
```

Status reporting (`GET /v1/kyc/status`): the user's `kyc_status`/`kyc_tier`
plus the latest attempt per id type; fingerprints are never serialized.

### 5.6 Bytid client (`kyc/bytid.go`)

```
Enabled = API key non-empty; IsSandbox = key starts "uvk_test_"; HTTP timeout 25s
every call: Authorization Bearer <key>, one X-Request-Id reused across retries,
  up to 3 attempts with 150ms/450ms backoff, aborting on context deadline
retryable = HTTP 429 or ≥5xx (transport errors retryable; other 4xx terminal);
  transport errors are never wrapped (they can contain the URL)
response envelope {success, data, error{code,message}}; error code falls back
  to "http_<status>"; body capped at 2 MiB
verify(): POST /identity/{nin|bvn}[ /face-match] {id_number, names?, dob?,
  reference?, selfie_image?, liveness_session_id?}  ("include_photo" is never sent)
  ON 409 duplicate_reference with a reference → fetch the original verification
    instead of re-charging (GET /verifications?reference=…, then the full record)
liveness: POST /liveness/sessions, GET /liveness/sessions/{id},
  POST /liveness/sessions/{id}/simulate {outcome} (refused for live keys)
fields are read from the response's data map by first matching key spelling;
  face-match/duplicate-check are read top-level only
```

### 5.7 Bytid webhook (`POST /v1/webhooks/bytid`)

```
IF no webhook secret configured → 503 (fail closed)
verify header "t=<unix>,v1=<hex>": timestamp within ±5 minutes AND
  constant-time HMAC-SHA256(secret, "<t>.<raw body>") — else 401
parse envelope {id, type, data}; empty id or data → 400
INSERT webhook_events(provider=bytid, event_id=id, sha256(body))
  ON CONFLICT DO NOTHING; a duplicate already "processed" → ack 200;
  a duplicate in any other state → reprocess under the existing row
dispatch by type:
  verification.completed: reference required; load attempt by
    "paysplit-<id>" reference; unknown or non-pending → ack and stop;
    if the event carries no names, fetch the authoritative verification from
    Bytid and prefer it (same reference, has a name); requireFace =
    metadata face_match OR service key ends "_face_match";
    run the same applyIdentity as §5.3 with empty submitted demographics
    (a rejected/failed outcome is still acked — it is already terminal)
  liveness.completed: load; store provider outcome; applyLivenessResult
  anything else (incl. test pings) → log ignored; ack
ON processing error: mark the event failed with the error → 500 (provider retries)
ON success: mark processed → 200 {"received":true}
```

### 5.8 Tier limits at point of use (`kyc/models.go: Limits.CheckPayout`)

```
CheckPayout(tier, amountKobo, dailySoFarKobo):     // tier clamped to 0..3
  IF per-txn limit ≤ 0 OR amount > per-txn limit → limit exceeded
     (tier 0 always fails: it may receive but may not disburse)
  IF dailySoFar + amount > daily limit → limit exceeded
dailySoFar = SUM(amount) over the user's payouts created since (now - 24h)
  with status pending|processing|success        // reserved money counts
```

---

## 6. Money, ledger, and wallets

*Transliterates `internal/money/money.go`, `internal/ledger/*`, `internal/wallet/*`.*

### 6.1 Kobo arithmetic (`money` package)

Money is an `int64` count of kobo; floating point is never used.

```
Add: a + b
Sub: IF b > a → error negative amount; ELSE a - b
PercentBps(bps): IF bps ∉ [0,10000] or value < 0 → error
  return floor(value * bps / 10000)        // residue kobo remain with the owner
Naira(): render as "1234.56" (sign-aware). ParseNaira(): trims space, strips one
  leading "₦" and all commas, optional leading "-", at most 2 fraction digits
  (right-padded), e.g. "₦1,234.5" → 123450; "1.234" / "1." / junk → error
```

### 6.2 Posting a ledger transaction (`ledger.Post`, caller-owned transaction)

Account classes have a *normal side*: asset/expense increase on debit,
liability/equity/revenue increase on credit. All balances are stored in
normal-side terms.

```
Post(req):                                   // does NOT begin/commit — caller's tx
  IF reference, kind, or description empty → invalid posting
  IF fewer than 2 postings → empty postings
  FOR each posting: account required; amount > 0; direction ∈ {debit, credit};
    each account at most once per transaction (else duplicate-account error)
  IF total debits != total credits → unbalanced error
  rows = the accounts, SELECT … FOR UPDATE ORDER BY id   // deterministic lock order = no deadlock games
  IF any account missing → account-not-found error
  INSERT ledger_transactions(reference UNIQUE, kind, description, reverses_id?)
  FOR each posting (input order):
    delta = +amount if direction == account.normal_side else −amount
    after = account.balance + delta
    IF after < 0 → insufficient-funds error        // the ledger refuses overspending
    INSERT ledger_entries{…, balance_before, balance_after}
    UPDATE ledger_accounts SET balance = after
  return the transaction with its entries
```

Invariants: ≥2 postings; debits = credits; no negative ending balance;
each entry records before/after balances. Entries and transactions are
append-only (migration 00002 triggers reject UPDATE/DELETE).

**Reversal** (`ledger.Reverse`): load the original by reference; IF any
transaction already reverses it → already-reversed error (also DB-unique);
post the mirror image (directions flipped, same amounts/accounts) with
`kind = "<original kind>.reversal"` and `reverses_transaction_id` set. The
original row is never modified.

### 6.3 Seeded system accounts (`ledger.SeedSystemAccounts`, idempotent)

Five chart-of-accounts rows, inserted `ON CONFLICT DO NOTHING` at startup
and during wallet provisioning:

| Code | Name | Class (normal side) |
|---|---|---|
| `ASSET:PAYSTACK_CLEARING` | Paystack clearing | asset (debit) |
| `LIABILITY:PAYOUT_PAYABLE` | Payouts payable | liability (credit) |
| `EXPENSE:PAYOUT_FEES` | Payout provider fees | expense (debit) |
| `REVENUE:FEE_INCOME` | Fee income | revenue (credit) |
| `EQUITY:OPENING_BALANCE` | Opening balance equity | equity (credit) |

Each user wallet is backed 1-to-1 by a liability ledger account coded
`LIABILITY:WALLET:<wallet uuid>`; looking up a missing system account fails
loudly rather than defaulting.

### 6.4 Wallets (`wallet` package; table `wallets`, unique per (user, type))

Types are exactly `collection` and `savings`; balances are never negative
(DB check + service guard below).

```
Provision(userID) [inside registration tx]: seed system accounts; for
  collection then savings: INSERT wallet ON CONFLICT (user,type) DO UPDATE
  (returns the existing row) + INSERT its ledger account ON CONFLICT DO NOTHING
List: caller's wallets, collection first
Get(id): WHERE id AND user_id — anyone else's wallet is simply not found (404)
Statement(transactions|statement): ownership-check, resolve the wallet's
  ledger account, list entries newest-first; ?from inclusive, ?to exclusive
  (RFC3339 if supplied); pagination default 50 / max 200
Receipt(entryID): load the entry JOINed to its account+wallet matched on
  entry id AND owner = caller; additionally require wallet id to match the
  requested wallet — so system-account entries can never produce a receipt
```

Money-moving primitives (internal only; each posts a balanced 2-line ledger
transaction in the caller's tx, then adjusts the wallet projection):

| Primitive | Ledger movement | Projection |
|---|---|---|
| `CreditDeposit` | Dr clearing / Cr wallet (`deposit`) | +amount |
| `Transfer(from→to)` | Dr from / Cr to (`allocation`) | −/+ amount |
| `DebitForPayout` | Dr wallet / Cr payouts-payable (`payout_reserve`) | −amount |
| `SettlePayout` | Dr payouts-payable / Cr clearing (`payout_settle`) | — |
| `ReversePayout` | Dr payouts-payable / Cr wallet (`payout_reversal`) | +amount |
| `ReverseDepositCredit` | Dr wallet / Cr clearing (`deposit_reversal`) | −amount |

The projection update is guarded atomically
(`WHERE available_balance + delta >= 0`, else insufficient-funds) — a second
guard on top of the ledger's own no-negative rule, and the invariant
reconciliation (§6.5) checks.

### 6.5 Reconciliation (`GET /v1/admin/ledger/reconciliation`, admin only)

```
FOR every ledger account: computed = Σ(+amount if direction==normal_side else −amount)
  IF stored balance != computed → drift{source:ledger_account}, balanced=false
global: IF total debits != total credits → drift{source:global}
FOR every wallet: IF projection != its ledger balance → drift{source:wallet_projection}
return {accounts_checked, entries_checked, total_debits_kobo, total_credits_kobo, balanced, drifts}
HTTP: 200 if balanced, 409 if any drift
```

---

## 7. Beneficiaries and bank resolution

*Transliterates `internal/beneficiary/*` (provider calls go through the
gateway in §11; per-provider mapping verification lives here).*

DB: `beneficiaries` has a partial unique index on `(user, bank_code,
account_number) WHERE deleted_at IS NULL` — duplicates are rejected at the
database (→ 409 `beneficiary_exists`). `beneficiary_provider_mappings` holds
one row per (beneficiary, provider) with `verified|unverified` status, the
verification `method`, and `verified_at`. Endpoints (`/v1/banks`,
`/v1/beneficiaries…`) are authenticated; none require idempotency keys.

### 7.1 Bank list and account resolution

```
Banks(): in-process cache (1h, mutex-guarded); on miss/expired call the
  primary provider's bank list; return [{name, code, slug}]
Resolve(accountNumber, bankCode):
  trim both; IF accountNumber is not exactly 10 digits (NUBAN) or bankCode
    empty → 422 invalid_account
  resolved = primary provider's account resolution
  IF resolved account name is empty → 422 invalid_account
  return {account_number, account_name, bank_code}
provider error mapping: unavailable/auth/unsupported kinds → 503
  bank_provider_unavailable; invalid-request/terminal → 422; else error propagates
```

### 7.2 Create / update / delete

```
Create(input):
  name trimmed ≤120 chars; account number 10 digits; bank code non-empty → else 422
  IF the primary provider cannot register recipients → 503 (fail closed at call time)
  resolved = Resolve(...)
  recipient = provider.RegisterBeneficiary{resolved name, account, bank}
  INSERT beneficiary{user, supplied name, bank, resolved account_name,
    recipient_code, status:active}
    → unique-index conflict ⇒ 409 beneficiary_exists
    // note: provider registration happens BEFORE the insert, so a duplicate
    // surfaces only after registration created the provider-side recipient
  recordMappings(beneficiary)          // §7.3; failures logged, never fail the create
  return 201
Update(id, patch):                     // only rows owned by caller and not deleted
  name-only / bank_name-only changes: store as-is (no provider calls)
  IF bank code or account number changed:
    re-Resolve + re-Register with the provider; replace account_name/recipient_code
  UPDATE …; unique conflict ⇒ 409
  IF the account changed: recordMappings(updated)   // re-verify from scratch
Delete(id): IF mappings enabled: invalidateMappings(beneficiary, "beneficiary_deleted")
  (load failure ignored); soft-delete (deleted_at=now, status=archived);
  already-gone → 404; return 204
List/Get: active rows only, caller-owned, newest first
```

### 7.3 Per-provider bank mappings (`recordMappings` / `invalidateMappings`)

Mappings are what routing trusts (§12); they are re-verified live, never
assumed portable between providers.

```
IF mappings feature disabled → both functions are no-ops (routing stays
  ineligible — fail closed)
recordMappings(b):
  registration provider (if any): upsert {provider, bank_code, status:verified,
    method:"recipient_registration", verified_at:now}
       // a successful registration proves the bank+account pair there
  secondary provider (if any), step by step — each failure upserts
    status:unverified with a method naming the stop reason, then stops:
    1. ListBanks fails → "<sec>_bank_list_unavailable"
    2. b.bank_code (trimmed, case-insensitive) not in the secondary's own
       bank list → "<sec>_bank_not_in_provider_list"
    3. ResolveAccount fails / empty name → "<sec>_name_enquiry_failed"
    4. resolved name ≠ stored account name (normalized: lowercase, trim,
       collapse whitespace) → "<sec>_name_mismatch"
    5. otherwise → verified, method "<sec>_name_enquiry+bank_list", verified_at=now
  mapping-write failures are logged (provider + error only) and never fail CRUD
invalidateMappings(b, method): upsert unverified (verified_at=NULL) for each
  configured provider, using the bank code as loaded
```

---

## 8. Split rules, preview, and execution

*Transliterates `internal/split/{rules,engine,execution,rules_repository,execution_repository,handler}.go`.*

### 8.1 Rules and the 100% cap

Rule types: `fixed` (amount + beneficiary), `percentage` (basis points +
beneficiary), `savings` (amount XOR basis points, **no** beneficiary).
Defaults on create: `priority=100`, `is_active=true`, `type=fixed`.
Update input uses pointers ("nil = unchanged"); changing the type first
clears the fields invalid for the new type, then applies explicitly
supplied fields (a `clear_beneficiary` distinction exists so that omitting
`beneficiary_id` on a savings rule means "none", not "unchanged").

Validation (after applying input; violations → 422):

```
name: trimmed non-empty, ≤100 chars
type ∈ {fixed, percentage, savings}; priority ∈ [0, 10000]
fixed:      amount > 0, percentage absent, beneficiary required
percentage: bps ∈ [1,10000], amount absent, beneficiary required
savings:    exactly one of amount>0 XOR bps ∈ (0,10000]; beneficiary absent
beneficiary (if set) must exist, be active, and belong to the caller → else 422
```

**100% cap** (create/update/activate, inside a transaction that first locks
the user row `FOR UPDATE`, serializing rule changes per user):

```
apply input; validate beneficiary; validate rule
IF the resulting rule is active AND has percentage_bps:
    total = Σ bps over the user's OTHER active percentage rules
    IF total + this_bps > 10000 → 422 "cannot exceed 100%"
write the rule
```

Fixed-amount rules have no bps and never count toward the cap; inactive
rules don't count (so deactivating while raising bps skips the check);
delete is a hard `DELETE` of the caller's own row. List order:
active first, then priority asc, then created asc.

### 8.2 Preview engine (`engine.Calculate`) — moves no money

```
Calculate(incomingKobo, rules):
  IF incoming ≤ 0 → error
  sort rules by (priority asc, rule id asc)          // input-order independent
  remaining = incoming; total = 0; seen = {}
  FOR each rule:
    IF rule id missing or duplicated → invalid-rule error
    desired = fixed: amount
              percentage: floor(incoming * bps / 10000)   // % of ORIGINAL incoming
              savings: amount, or floor(incoming * bps / 10000)
    IF desired == 0 → skip (no allocation emitted)
    IF desired > remaining → InsufficientFunds{rule, requested, remaining}   // hard error, never partial
    kind = savings if type==savings else payout
    emit allocation{rule_id, kind, beneficiary_id, amount}; total += desired; remaining -= desired
  ASSERT total + remaining == incoming
  return {incoming, allocations, total_allocated, remainder}
```

Invariant: `incoming = total_allocated + remainder`, always; the remainder
stays in the collection wallet. Percentages are floored per rule against
the original amount, not against what's left.

### 8.3 Execution (`execution.Execute`) — inside the caller's transaction

```
Execute(userID, amountKobo, source, salaryDepositID, reference):
  IF amount ≤ 0 → error
  result = Calculate(amount, user's active engine rules)     // any error aborts
  collection = user's collection wallet; savings = savings wallet (if needed)
  INSERT split_executions{user, salary_deposit_id, reference, source,
    incoming/total/remainder, status:processing}
  FOR each allocation, in engine order:
    IF kind == savings:
        INSERT allocation{succeeded, destination = savings wallet}
        wallet.Transfer(collection → savings, amount,
          ledgerRef "<reference>:savings:<rule-id>")       // error aborts everything
    ELSE (payout):
        INSERT allocation{status:pending}                // NOT funded or sent here;
                                                         // returned for the payout domain to act on
  RefreshExecutionStatus; return execution + allocations
```

Execution status derivation: any allocation `pending|processing` →
execution `processing` (no `completed_at`); else any `failed` →
`partially_failed`; else `completed`. So a split containing a payout stays
`processing` until the payout domain resolves it; savings-only/empty splits
complete immediately. The DB enforces one execution per `salary_deposit_id`
and `total_allocated + remainder = incoming`.

`POST /v1/splits/execute` (202, `Idempotency-Key` required) delegates to a
`ManualExecutor` implemented by the payout domain (§9.10) with optional
`salary_deposit_id` / `payroll_source_id` selection; provenance sufficiency
rules live there. Reads: owned execution + allocations, or the caller's
executions newest-first.

---

## 9. Money in: dedicated accounts, deposits, salary identification, schedules

*Transliterates `internal/payment/{handler,account}.go`,
`internal/payout/{service,deposit_reconcile,reversal}.go`,
`internal/salaryid/*`, `internal/scheduler/*`. Provider mechanics are §11;
webhook ingestion that feeds this section is §13.*

### 9.1 Dedicated collection account (`GET/POST /v1/payments/virtual-account`)

```
GET: the caller's earliest ACTIVE virtual account; none → 404 virtual_account_not_found
POST (Idempotency-Key required; body ≤64KiB, optional identity fields):
  IF an active account already exists → return it (checked before tier/provider)
  IF the provider provisioner is not wired → 503 provider unavailable
  IF user.kyc_tier < 1 → 403 kyc required
  IF user.kyc_tier < 2 → 403 ownership evidence required     // EVERY provider:
      demographic-only Tier 1 can never provision an account
  IF the provider requires identity (Monnify):
      identity number must be present, type ∈ {bvn, nin}, exactly 11 digits → else 400
      IF no identity binder is wired → 403 identity mismatch (fail closed, no provider call)
      binder must confirm a verified KYC fingerprint for (type, number) owned
        by THIS user (any key version) → else 403 identity mismatch
  account = provider.ProvisionVirtualAccount(email, names, phone, preferred bank,
            identity)          // identity forwarded in memory only, never persisted/logged
  IF provider errors → 502; IF it returns an empty account number → error (never invent one)
  INSERT the active account (provider_account_reference nullable, e.g. Monnify's)
  ON the (provider, reference) unique conflict (a concurrent request won) →
    return the existing active account
  respond 201
```

### 9.2 Recording a verified deposit (`RecordDepositFrom`)

Called only after the webhook/reconciliation path has verified the deposit
against the provider (§13). Runs in one transaction:

```
created = INSERT salary_deposits … ON CONFLICT (provider, provider_reference) DO NOTHING
  new row: status=received, classification_status=pending_evidence
IF not created → return (false)      // duplicates write NO provenance, enqueue NOTHING
IF salary-identification service wired:
  RecordUnconfirmedCredit(user, deposit, amount, ref "credit:<provider>:<providerRef>")   // §9.6
  IF sender evidence present: RecordEvidenceSnapshot(...)                                   // §9.5
  enqueue classify_salary_deposit{deposit_id} scheduled 1 second in the past
enqueue process_salary_deposit{deposit_id} at now
```

### 9.3 Crediting and automatic distribution (`ProcessSalaryDeposit`, retryable tx)

```
lock deposit row; load user; lock collection wallet
IF deposit already has a split execution → return (done exactly once)
IF NOT already credited:
  IF classification == held_reversed → mark processed; return   // a proven reversal beat the job: never credit
  wallet.CreditDeposit(amount, ref "deposit:<depositID>")       // unconditional accounting credit
  deposit.status = processing; re-read the fresh wallet balance
  IF distribution must be held (any gate below):
      enqueue deduped "held" notification (key held:<depositID>); deposit.status = processed; return
        // money is credited, just not distributed
IF already credited (re-drive after classification/confirmation): same gates → return nil if held
GATES (any one holds distribution):
  effectiveAutoSuspended (§9.7) OR classification != salary_eligible OR
  user deficit > 0 OR activation blocked (provenance drift / coverage gap, §9.6)
distributable = deposit.amount − Σ already-consumed provenance for this deposit
IF distributable ≤ 0 → return
IF wallet available < distributable → log and return          // fail closed, no partial distribution
exec = split.Execute(source=webhook, salary_deposit_id, ref "split:<depositID>")
  ON a business split error (insufficient funds / invalid rule / invalid amount):
      notify "failed"; deposit.status = processed; return     // funds stay in the collection wallet
  (other errors propagate: tx rolls back, job retries)
createPayouts(exec)                                            // §10.2
IF salary-ID wired: moved = succeeded savings + Σ payouts created
  IF moved > 0: Consume(bucket=identified, this deposit, ref "consume:exec:<execID>")
      // atomic — failure rolls back credit + split + payouts together
refresh execution status; notify split result; deposit.status = processed
```

### 9.4 Deposit discovery reconciliation (`ReconcileDeposits`, every 10 min)

Backstop for missed webhooks. Runs per configured deposit provider; a run
record (`reconciliation_runs`) captures scanned/reconciled/discrepancy counts.

```
Paystack: cursor = stored "paystack_deposits" cursor, else now−24h
  page ListTransactions{from:cursor, to:now, status:success, 50/page} to the limit
  per transaction, move the max PaidAt into a pending cursor
  ONLY after every page processed without error → persist the cursor
    (any error aborts the pass BEFORE advancing — nothing is skipped silently)
Per listed transaction (both providers):
  IF status != success OR reference empty OR amount ≤ 0 → skip silently
  Paystack: channel != dedicated_nuban → skip (an ordinary payment, not an anomaly)
  verify with the provider (VerifyTransaction) — error aborts the pass, no credit
  IF verified status/amount/currency mismatch → discrepancy (verification_mismatch /
    unsupported_currency / attribution_mismatch), never a credit
  resolve the owner from the active virtual account (account number / account
    reference); unknown → discrepancy unmatched_deposit
  discrepancies are deduplicated on (kind, entity, entity_id) and never touch the ledger
  RecordDepositFrom(verified amounts…)       // the duplicate-safe path of §9.2
Monnify: same, per active reserved account (oldest first), requiring the
  verified account reference to match the scanned account and its owner
```

### 9.5 Salary classification: evidence, fingerprints, owner confirmation

**Sender fingerprinting** (`salaryid/senderkeys.go`): digits-only account
number, HMAC-SHA256 over `"<lower(provider)>|<bank>|<digits>"`, stored
versioned as `"<keyVersion>:<hex>"`. Empty key or empty digits → empty
fingerprint (evidence is never fabricated). Rotation: new evidence/sources
always use the current key; verification accepts current, previous-version,
and legacy bare fingerprints (constant-time compare). Note: with the key
missing, deposits simply never gain fingerprint evidence — they stay
unconfirmed and no source can be created.

**Evidence snapshot** (`RecordEvidenceSnapshot`): from `pending_evidence` or
`awaiting_confirmation` only (else invalid-transition). Updates only
non-empty fields (sender name/bank/account fingerprint/last-4/narration);
first snapshot moves the deposit to `awaiting_confirmation` with a
classification event.

**Enrichment job** (`classify_salary_deposit` → `EnrichAndClassify`):
snapshot only — it **never classifies**. Load the deposit; terminal
classifications no-op; fetch the authoritative transaction (terminal
provider errors → stay unconfirmed quietly; transient errors → job retry;
record mismatch → no snapshot); snapshot the evidence in its own
transaction.

> **Tier-A rule (in-code):** trusted sender + matching narration/amount is
> *not* authenticated payroll-purpose evidence for either provider.
> `salary_eligible` is reachable **only** through explicit owner
> confirmation (§9.5.1). There is no automatic salary identification.

#### 9.5.1 Confirm salary (`POST /v1/salary-deposits/{id}/confirm-salary`)

```
capture deficitBefore (read error → 0)
IN ONE TRANSACTION: ConfirmSalary(...); enqueue deduped notification
  (key confirmed:<id>); enqueue process_salary_deposit{deposit_id}
AFTER: IF the user's deficit decreased → deduped deficit_recovered:<id> notice
return the deposit view

ConfirmSalary:
  lock deposit; foreign owner → 404
  IF already salary_eligible → return (idempotent, checked BEFORE tier)
  IF held_reversed → invalid transition
  IF user tier < 2 → 403 tier insufficient
  IF the caller asked to create a payroll source:
      fingerprint must be non-empty → else 422 insufficient evidence
      create the source (§9.5.3)
  IF any split execution already exists for this deposit → invalid transition
  AllocateToIdentified(sourceID?, ref "confirm:<depositID>"):

AllocateToIdentified:
  lock deposit; IF entry ref+":from" exists → return (idempotent replay)
  status must be pending_evidence | awaiting_confirmation | non_salary_confirmed
  IF a payroll source is named: must exist for this user, be active, and its
    provider must equal the deposit's provider
  lock provenance balances (§9.6)
  allocatable = deposit.amount − deposit.consumed − deposit.identified
  IF allocatable ≤ 0 → nothing to allocate
  IF allocatable > aggregate unconfirmed counter → insufficient-unconfirmed
  IF allocatable > THIS deposit's unconfirmed availability (from entries) →
    insufficient-unconfirmed     // historical/unattributable deposits can never allocate
  cover = min(counter.deficit, allocatable)
  entries: reclassify_from_unconfirmed −allocatable (ref:from);
    +(allocatable−cover) reclassify_to_identified (ref:to) if > 0;
    −cover deficit_covered, bucket deficit (ref:cover) if > 0
  counters: unconfirmed −= allocatable; identified += allocatable−cover; deficit −= cover
  deposit → salary_eligible, identified_kobo += allocatable,
    payroll_source_id COALESCE(new, existing); classification event
```

#### 9.5.2 Confirm non-salary (`POST …/confirm-non-salary`)

```
lock deposit; foreign → 404
already non_salary_confirmed → return (idempotent)
pending_evidence | awaiting_confirmation → no bucket movement
salary_eligible: IF consumed_kobo != 0 → invalid transition (consumed provenance immutable)
  net = identified_kobo − deficit-covered-for-deposit (≥0)
  IF net > 0: move net identified → unconfirmed with fixed entry references
  deposit: status=non_salary_confirmed, identified=0, consumed=0, payroll_source_id=NULL
held_reversed or anything else → invalid transition
No money moves and no distribution job is enqueued.
```

### 9.5.3 Payroll sources (`/v1/payroll-sources`)

```
CREATE: sender_account_number required; fingerprint = FingerprintCurrent(provider, bank, account)
  empty fingerprint (no digits / no key) → 422, before any write
  forms = AllFingerprints(provider, bank, account)   // current+previous+legacy-bare forms
  validate provider ∈ {paystack, monnify}, amount_min ≤ amount_max (if both set) → else 400
  IN THE CALLER'S TRANSACTION (B17, migration 00016):
    lock the user row FOR UPDATE (serializes creators per user, across instances)
    IF any ACTIVE source of this user+provider has a form set overlapping
      `forms` (or primary fingerprint in forms) → ErrConflict (409); nothing written
    INSERT active source with sender_fingerprints = forms (existing partial
      unique index is the same-version backstop); raw account never stored
LIST: caller's sources, created_at order (fingerprints returned to the owner)
UPDATE (PATCH): owned row only; non-nil fields among {display_name, narration_pattern,
  sender_bank, amount_min_kobo, amount_max_kobo, is_active}; provider/fingerprint immutable;
  re-validate min ≤ max; IF is_active=true is supplied: same locked overlap
  check excluding this row — reactivation into a duplicate → ErrConflict
DELETE: soft-delete (is_active=false; already gone → 404); returns the deactivated source (200)
```

Deactivation blocks new allocations naming that source. Cross-version
uniqueness (B17, Stage A): deposits snapshot the same form set at evidence
time, so the confirm-salary source-creation path runs the identical
overlap check. `DetectDuplicatePayrollSources` reports pre-existing
overlapping active groups read-only (remediation = deactivate superseded
rows; never delete/merge/reassign). See `docs/PREPUBLICATION_AUDIT_REPORT.md`.

### 9.6 Provenance accounting (`salaryid/service.go`)

Truth = append-only signed `provenance_entries` per bucket;
`user_provenance_balances` counters are the cached aggregate and must mirror
the entry sums. Buckets: `identified`, `unconfirmed`, `deficit`, plus signed
consume/restore/reclassify movements. Per-deposit availability is always
recomputed from entries (clamped ≥0). Lock order: deposit rows → balances →
wallet. Counters may never go negative.

```
RecordUnconfirmedCredit(user, deposit, amount, ref):       // §9.2
  idempotent by ref (replay must match user/kind/deposit/amount, else conflict)
  INSERT +amount (unconfirmed, credit_unconfirmed); counter.unconfirmed += amount

Consume({user, executionID, amount, bucket, depositID?, payrollSourceID?, ref}):
  validate amount>0, ref, bucket ∈ {identified, unconfirmed}
  IF entries with this ref exist → return them (idempotent)
  candidates: deposit-scoped → that deposit (owner-checked; held_reversed rejected);
    else all the user's non-reversed deposits (optionally filtered by payroll
    source), oldest first, keeping those with entry-available > 0
  identified sufficiency: entry-available total ≥ amount AND spendable
    (counter.identified − deficit, floored at 0) ≥ amount → else insufficient-identified
  unconfirmed sufficiency: counter.unconfirmed ≥ amount AND entry-total ≥ amount,
    EXCEPT general/manual scope where a shortfall is written as ONE deposit-less
    aggregate entry (the historical backfill pool) instead of failing
  per candidate: INSERT −take (ref+":"+depositID); deposit.consumed_kobo += take
  counter bucket −= amount
  // scoped consumption NEVER uses the aggregate entry

RestoreAmount(consumptionEntryID, amount, ref):
  original must be a deposit-scoped consume entry (aggregate entries are unrestorable)
  magnitude = −original − already-restored; request must be ≤ magnitude (0 = full remainder)
  INSERT +magnitude restore entry mirroring deposit/payroll/execution/bucket; refund counters
RestoreForExecution(executionID, amount, refPrefix): restore oldest-first up to amount

ReconcileProvenance / ActivationReport (READ-ONLY):
  entry sums per bucket vs counters; per-deposit consumed vs entries → drift list
  coverageGap = (identified + unconfirmed − deficit + deficit-covered) − wallet available
  HasDrift = any drift OR coverageGap != 0
  steady-state identity: identified + unconfirmed − deficit + covered == wallet available
  NEVER adjusts wallets/counters/classifications
```

### 9.7 Global suspension (`AUTO_DISTRIBUTION_SUSPENDED` + `system_controls`)

```
effectiveAutoSuspended:
  IF the per-instance env flag is true → true (DB not consulted)
  IF salary-ID is not wired → false
  read the DB control row; ON READ ERROR → log and return TRUE   // fail closed
  ELSE the DB value (missing row → false)
SetAutoDistributionSuspended(actor, reason): upsert the control row in the caller's tx
```

Effects: automatic (webhook) distribution is held after crediting;
scheduled runs skip-and-notify. Unaffected, by design: deposit crediting and
manual execution. `GET /v1/admin/salary-identification/status` (admin)
reports the DB value only (env suspension is not reflected there), plus the
read-only activation report: drift-user count and bucket totals — never any
sender evidence or fingerprints. `PUT …/suspension` (admin) writes the DB
control with `actor = admin:<principal id>`.

### 9.8 Deposit reversals (provider says the money was taken back)

**Evidence detector** (`salaryid/detector.go`): *verified* needs normalized
status `reversed` AND raw status ∈ {"", `reversed`, `reversal`,
`charge_reversed`} from the authenticated verify API. Anything merely
containing "revers" — and **all webhook payloads** — are incident-only.

**Periodic pass** (`payout.VerifyDepositReversals`, every 10 min, limit 50):
deposits are processed in durable progress order
(`COALESCE(reversal_checked_at, created_at)`, then id) so checked ones move
to the back and progress survives restarts.

```
FOR each salary_eligible deposit:
  svc = the deposit's provider transaction service (none → skip, NOT marked checked)
  rec = VerifyTransaction(reference)
  IF error: terminal provider error → mark checked (attempts+1); else leave unchecked to retry next pass; continue
  mark checked (attempts+1)
  IF rec is nil or a different reference → continue
  detector verdict:
    verified → HandleVerifiedDepositReversal(deposit, rec.amount)   // error aborts the pass
    incident → ReportUnverifiedReversalEvidence (medium discrepancy, NO debit)
```

**Applying a verified reversal:**

```
amount = min(reported, deposit.amount)
lock deposit; IF already held_reversed → return (idempotent)
lock wallet; walletDebit = min(amount, wallet available)          // never overdraw
IF walletDebit > 0: ReverseDepositCredit(walletDebit, ref "deposit_reversal:<id>")
provenance ReversalDebit(amount, ref "reversal:<id>"):   // idempotent probes first
  takeIdentified from this deposit's identified-available; then unconfirmed;
  the remainder (already-consumed money) becomes DEFICIT (entries: −identified,
  −unconfirmed, +deficit); counters moved likewise
deposit → held_reversed (identified_kobo := consumed_kobo); classification event
discrepancy incoming_deposit_reversed (high) + deduped notification reversal:<id>
```

While `deficit > 0` (or drift/coverage-gap ≠ 0, or suspension is on),
automatic and scheduled identified distribution stays blocked; crediting
and manual execution continue. (Faithful quirk: the deficit check itself
returns *not suspended* on a balances-read error, while activation-block
still blocks on any reconciliation error/gap.)

### 9.9 Schedules (`/v1/schedules`)

```
Validate: frequency ∈ {monthly, weekly, biweekly}; monthly day_of_month ∈ 1..28;
  amount_kobo, if set, > 0
Create: next_run_at = FirstRun(now) — weekly now+7d; biweekly now+14d;
  monthly 09:00 UTC on the configured day (this month if future else next month)
  is_active default true; allow_partial_distribution default false;
  payroll_source_id stored as supplied (existence/ownership NOT checked here)
Update: owned row; non-nil fields only (nil payroll_source_id = unchanged, clearing
  unsupported); a frequency change or any day_of_month recomputes next_run_at
Delete: hard delete, owner-scoped → 204
```

**Due claiming** (`RunDue`, every 30s): in one retryable transaction
`SELECT … FOR UPDATE SKIP LOCKED` the due active schedules (limit 50), advance
each `next_run_at` (repeatedly by 7d/14d/monthly-09:00 until > now — **missed
cycles are skipped, not replayed**), and enqueue `run_schedule{schedule_id}`.
Claim + advance + enqueue commit atomically, so concurrent workers cannot
double-fire an occurrence, and a skipped occurrence is never retried.

**Run** (`ExecuteScheduled` → shared `execute(source=scheduled)`):

```
load schedule; missing or inactive → return nil (no-op)
amount = schedule.amount_kobo, or 0 = "all spendable identified funds"
caps under lock: IF effectively suspended → ErrAutoDistributionSuspended
  IF salary-ID wired:
    spendable = max(entry-sum identified (payroll-scoped if set) − deficit, 0)
    IF activation blocked → ErrProvenanceDriftSuspended
    IF amount == 0 → amount = spendable
    IF spendable < amount:
        IF allow_partial AND spendable > 0 → amount = spendable
        ELSE → skip: ErrScheduleInsufficientIdentified   // unconfirmed funds are NEVER topped up
IF amount ≤ 0 OR wallet available < amount → wallet.ErrInsufficientWalletBalance
split.Execute(source=scheduled); createPayouts (§10.2)
IF moved > 0 → Consume(bucket=identified, payroll-scoped, ref "consume:exec:<id>")
notification on skip: insufficient-identified/suspended/drift → deduped per
  schedule per day (key schedule_skip:<id>:<date>); wallet-insufficient → log only
```

### 9.10 Manual execution (`POST /v1/splits/execute`, 202, idempotency key)

`ExecuteManual` deliberately applies **none** of the automatic gates (no
suspension check, no deficit/activation block, no identified pre-cap):

```
load user; lock provenance balances (if wired); lock collection wallet
IF amount ≤ 0 OR wallet available < amount → insufficient funds
split.Execute(source=manual, ref "split:manual:<uuid>"); createPayouts (§10.2)
IF salary-ID wired AND moved > 0:
  IF salary_deposit_id given: load it (foreign/missing → 404);
    bucket = identified if classification==salary_eligible else unconfirmed;
    Consume(bucket, deposit-scoped, ref "consume:exec:<id>")
  ELSE IF payroll_source_id given: must exist for this user (404 otherwise;
    note: no active/provider check on this path);
    Consume(bucket=identified, payroll-scoped, ref …)
  ELSE (general): unconfirmedPortion = min(moved, counter.unconfirmed);
    Consume(unconfirmed, ref+":unconf") for that portion, then
    Consume(identified, ref+":ident") for any remainder
     (each skipped when its portion is 0)
refresh execution; notify; return the execution
```

---

## 10. Payouts and the payment-intent lifecycle

*Transliterates `internal/payout/{service,routing,models,repository,handler,admin}.go`
and the intent tables from migrations 00004/00007. Provider mechanics are
§11–12.*

### 10.1 States and the one rule that matters

Payout: `pending|processing|success|failed|reversed`. Payment intent
(the payout's single source of truth for provider outcome):
`created|submitted|processing|unknown|succeeded|failed|reversed`
(terminal = succeeded/failed/reversed). Attempts are persisted as
**`submitted` before any network call**, at most one active attempt per
intent; a submitted attempt belongs to its provider forever.

### 10.2 Creating payouts from split allocations (`createPayouts`)

```
IF user tier < 2: mark every pending payout allocation failed
  ("ownership verification required"); return     // savings already applied stay valid
dailyTotal = Σ today's payouts in pending|processing|success (UTC day start)
FOR each pending payout allocation:
  fail(reason) := allocation → failed + failure notification (notification error logged only)
  IF KYC limits.CheckPayout(tier, amount, dailyTotal) fails → fail("exceeds KYC tier limit"); continue
  IF beneficiary missing, or its recipient_code is nil → fail("destination …"); continue
  INSERT payout{provider:paystack (projection; routing may update it later),
    reference "payout:<allocationID>", recipient_code snapshot, status:pending}
  DebitForPayout(amount, ref "payout_reserve:<payoutID>")     // wallet fund reservation
    IF insufficient wallet/ledger → fail("insufficient wallet balance"); continue
       (the payout row was already inserted; the allocation fails, the reserve was refused)
  allocation → processing; dailyTotal += amount
  enqueue process_payout{payout_id}
```

### 10.3 Processing one payout — legacy single-provider path (`processPayout`)

```
tx1: lock payout; pending → processing (attempts+1); processing → continue (reconcile only);
  any other status → return (terminal). EnsureIntent (created; insert-on-conflict-do-nothing)
  IF intent terminal → syncFromTerminalIntent and stop
tx2: lock payout + intent; IF intent.state != created → reconcile only, NEVER blind-resubmit
  require tier ≥2 (else abort — funds stay reserved)
  reference = payout.reference (attempt 1) else "<reference>:r<n>"
  CreateAttempt(submitted); guarded created→submitted (provider+reference); set current attempt; audit event
InitiateTransfer(recipient_code, amount, attempt reference):
  pre-submission error (local refusal, e.g. open circuit — gateway.IsPreSubmission)
    → attempt rejected_before_submission; release routing reservation if any;
      intent submitted→created (provider/reference/current cleared); wallet funds STAY reserved;
      return error (job retries later)
  ambiguous error (transport/timeout/5xx/classified-ambiguous — gateway.IsAmbiguous)
    → VerifyTransfer on the SAME provider with the same reference:
        success → applyTransferStatus
        failure → markIntentUnknown     // payout stays processing, funds reserved;
                                         // only an authoritative terminal answer may release them
  other (authoritative) error → failPayout("provider rejected")
  a transfer result → applyTransferStatus (§10.5)
```

### 10.4 Routed path (`processPayoutRouted` — when the routing engine is enabled)

Loop (≤5 iterations); **routing decision, attempt, and funding reservation
are persisted in one transaction before any network call**:

```
routeAndCreateAttempt(previousOutcome, manualRetry):
  lock payout; pending → processing; processing → continue; else terminal-return
  EnsureIntent; IF intent terminal (≠failed) → sync-from-terminal, handled
  IF intent submitted|processing|unknown → EXISTING: reconcile only, never reroute
  lock intent; require tier ≥2 for any NEW attempt
  beneficiary facts read (account/bank/name/recipient — never logged)
  advisory-lock each candidate provider's funding; build descriptors (§12.2):
    AdminDisabled from persisted status; Verified re-derived ONLY from
    passed+unexpired transfer_initiation evidence for the provider's actual
    environment (config flags never authorize)
  effectivePrevious = previousOutcome, else derived from the latest attempt;
    contradictory = (open/acknowledged late_event_after_failover discrepancy)
      OR (failed attempt whose raw provider status looks successful)
  IF manualRetry AND first evaluation AND previous is terminal AND not contradictory:
    clear previousOutcome        // one fresh selection for an explicit user retry;
                                   // later iterations in this job stay strict
  decision = router.Evaluate(§12.3)   // timeout = ROUTING_DECISION_TIMEOUT
  IF no selection → persist decision (no attempt) → no-provider outcome (§10.4.1)
  IF the selected provider has no local transfer service → decision becomes
    "selected_provider_unavailable" → no-provider (pre-submission)
  IF intent failed → ResetIntentForRetry (→created, attempt history preserved)
  reference = canonical (attempt 1) else "<canonical>:<provider>:<n>"
    // provider-specific: a reference is NEVER reused across providers
  CreateAttempt; guarded created→submitted; current attempt; audit event;
  InsertDecision(attempt); InsertReservation(amount+fee) if funding known;
  SetPayoutProvider(the selected provider, as a projection)

exactly ONE submission per iteration:
  no local service for the provider, or destination preparation incompatible
    → markPreSubmissionRejected; previousOutcome = pre-submission; CONTINUE loop
  InitiateTransfer:
    pre-submission error → markPreSubmissionRejected; CONTINUE      // the ONLY automatic failover
    ambiguous error → VerifyTransfer (same provider): applied if it answers,
      else markIntentUnknown and stop
    authoritative error OR status=failed → attempt failed (terminal), routing
      reservation released, intent → failed; CONTINUE loop
      // policy: post-submission terminal failure is NOT auto-resubmitted elsewhere;
      // re-evaluation finds no safe selection → §10.4.1 fails the payout
    status=success → applyTransferStatus; stop
    anything else (processing/pending/MFA/unknown) → applyTransferStatus; stop (no failover)
```

#### 10.4.1 No eligible provider

```
IF contradictory evidence (current or previous) → error, funds reserved, job retries later
IF previous outcome is pre-submission → error, funds reserved until conditions change
IF previous outcome is terminal:
    (stale automatic job racing an explicit retry's reset → no-op return)
    ELSE failPayout               // release the wallet reserve exactly once (§10.5),
                                  // restore provenance (§10.5)
ELSE → error (retry later)
```

### 10.5 Applying provider outcomes to intents and wallets

```
applyTransferStatus(result):
  success  → completePayout
  failed   → failPayout
  reversed → reverseSuccessfulPayout
  other    → markIntentProcessing (payout→processing, attempt stores raw status, funds stay reserved)

completePayout (success):
  IF payout already success+succeeded → return
  IF payout failed|reversed → LATE SUCCESS: log + critical deduped discrepancy
    late_event_after_failover + audit event; NEVER settle or re-credit automatically
    (the reserve was already released — a human must resolve it)
  ELSE: SettlePayout (ref payout_settle:<id>); payout→success; allocation→succeeded;
    refresh execution; notify; intent→succeeded (routing reservation → consumed)

failPayout (authoritative failure):
  IF already failed → intent→failed only (no second release)
  IF success|reversed → log + audit only (manual review; nothing released)
  ELSE: ReversePayout (ref payout_reversal:<id>)            // reserve back to available, exactly once
    restoreProvenanceForPayout → RestoreForExecution(amount, "restore:payout:<id>:")   // §9.6
    payout→failed; allocation→failed; refresh execution; notify; intent→failed
      (routing reservation → released)

reverseSuccessfulPayout (provider reversed the money):
  IF payout != success: failed|reversed → intent→reversed only;
    else failPayoutTx (release + restore, payout→failed) then intent→failed
  IF payout == success:
    ledger.Reverse(the settlement, ref payout_settle_reversal:<id>; already-reversed tolerated)
    ReversePayout(wallet, payout_reversal:<id>); restore provenance
    payout→reversed; allocation→failed; refresh; notify; intent→reversed

transitionIntent (guarded): same-state = no-op; a terminal intent never rewinds
  (audit event "ignored"); updates the current attempt; routing reservation
  consumed on success / released on failed|reversed|pre-submission-rejection;
  every transition appends an immutable intent event.

ReconcilePayouts (every 5 min): intents in submitted|processing|unknown older
  than 2 minutes → reconcileIntent:
  terminal intent → syncFromTerminalIntent; no provider reference → no change
  owning provider's service missing → warn, return (funds reserved;
    NEVER verify through another provider)
  VerifyTransfer error → warn, return (changes nothing)
  legacy processing payouts without an intent are adopted (created→submitted
    with the payout's provider/reference — metadata only), then reconciled
  ONLY an authoritative provider answer moves state (§10.5 above)
```

### 10.6 Manual retry (`POST /v1/payouts/{id}/retry`, 202, idempotency key)

```
lock payout; foreign owner → 404
IF status != failed → 409 not retryable      // incl. pending/processing/success/reversed AND
                                                // unknown/submitted originals (never failed):
                                                // retrying them could duplicate a payment
IF an open/acknowledged late_event_after_failover discrepancy exists → 409 contradictory evidence
  (checked BEFORE any debit)
require tier ≥2; lock wallet; available < amount → 422; re-check KYC tier limits
DebitForPayout(amount, ref "payout_reserve_retry:<id>:<attempts+1>")    // re-reserve
IF salary-ID wired: re-consume exactly what failPayout restored —
  Σ restore entries with prefix "restore:payout:<id>:", grouped by deposit+bucket,
  Consume each portion back into the same deposits/buckets (never silently draw other funds;
  legacy payouts without restore entries → no-op)
payout → pending (codes/errors cleared); ResetIntentForRetry (failed→created, history kept);
allocation → processing; refresh execution;
enqueue process_payout{payout_id, manual_retry:true}; return the payout
```

In the routed path, a manual retry permits exactly **one** fresh provider
selection after a terminal failure (contradictory evidence still blocks
everything); automatic/resumed jobs never carry `manual_retry`, and no
invocation auto-fails-over a post-submission failure.

Admin (role `admin`): `GET /v1/admin/discrepancies` lists financial
discrepancies (optional status filter); `POST …/{id}/resolve` records
status (`acknowledged|resolved|ignored`) + resolution + an immutable
discrepancy event — it **never posts ledger entries or moves money**;
resolving unblocks retry/routing gates (acknowledged still blocks).

---

## 11. Provider gateway: interfaces, adapters, resilient wrapper

*Transliterates `internal/payment/gateway/*`, `internal/payment/paystack/*`,
`internal/payment/monnify/*`, `internal/resilience/*`.*

### 11.1 The provider-neutral contract (`gateway.Provider` + capability interfaces)

Callers depend only on these interfaces; adapters translate every provider
quirk. Capabilities are named flags: `virtual_accounts`,
`virtual_account_verification`, `bank_listing`, `account_resolution`,
`beneficiary_registration`, `transfer_initiation`, `transfer_verification`,
`transaction_listing`, `deposit_discovery`, `webhook_verification`,
`webhook_normalization`, `health_monitoring`.

```
Provider: Name(); Capabilities()
VirtualAccountProvisioner: ProvisionVirtualAccount({email, names, phone,
  preferredBank, identityType bvn|nin, identityNumber /*transient: never persisted/logged*/})
VirtualAccountVerifier: GetVirtualAccount(customerCode)
BankDirectory: ListBanks() → [{name, code, slug, country}]
               ResolveAccount(number, bankCode) → {number, name, bankCode}
BeneficiaryRegistrar: RegisterBeneficiary({name, number, bankCode})
               → {provider, recipientCode, name, domain}
TransferService: InitiateTransfer({recipientCode, amountKobo, reason, reference,
                 destination?{number, bankCode, accountName}})
               VerifyTransfer(reference)
TransactionService: ListTransactions({from,to,status,page,perPage,accountReference})
               VerifyTransaction(reference)
WebhookVerifier: VerifyWebhook(body, headers) bool
WebhookNormalizer: NormalizeWebhook(body) → NormalizedEvent{eventID, eventType,
  rawType, reference, accountReference, amountKobo, status, reason, email,
  senderName, narration, paidAt}
HealthChecker: CheckHealth()
```

Canonical results carry **both** raw and normalized status (`success|failed|
reversed|pending|processing|unknown` for transfers; analogous for deposits).
Sensitive sender-evidence fields on deposit records must be fingerprinted
before persistence (§9.5).

### 11.2 Provider errors — the classification everything depends on (`gateway/errors.go`)

Kinds: `invalid_request, authentication, unsupported, insufficient_funding,
rate_limited, provider_unavailable, network_timeout, terminal_failure,
ambiguous_outcome, circuit_open`. Only an authoritative terminal answer is a
confirmed failure.

```
Ambiguous(err):  pre-submission OR circuit_open → false;
  kind ∈ {ambiguous, timeout, unavailable, rate_limited} → true;
  an unclassified (non-ProviderError) error → true      // never release funds on unknown errors
Retryable(err):  kind ∈ {rate_limited, unavailable, timeout}   // ambiguous is NOT retryable
PreSubmission:   produced locally BEFORE any provider call (open circuit, missing
  destination, missing config) — authoritative proof nothing was submitted;
  this is the ONLY error class eligible for automatic failover (§12)
HTTP classification: 401|403→authentication; 429→rate_limited; 408→timeout;
  502|503|504→unavailable; other 5xx→ambiguous; other 4xx→invalid_request;
  transport context-deadline→timeout, other transport errors→ambiguous
```

### 11.3 Registry (`gateway.Registry`)

```
Register(p): reject nil/empty name and duplicates
Get(name) / Default() (the configured PAYMENT_PROVIDER) / Names()
require[T](p, capability): the provider must declare the capability AND
  implement the interface, else unsupported-capability
Banks(name) needs bank_listing OR account_resolution (either suffices)
```

### 11.4 The resilient wrapper (`gateway.NewResilientProvider`) — breaker + retry per operation

Every provider call (except webhook verify/normalize and health probes,
which deliberately bypass breaker+retry so ingestion stays durable during
an outage, and probes work while the circuit is open) goes through:

```
call(op, readOnly, fn):
  IF breaker(op).Allow() is false:
      return ProviderError{kind:unavailable, "circuit breaker is open", PreSubmission:true}
      // the provider is never contacted → proven pre-submission rejection
  IF readOnly: run fn under the retry policy (§12.5):
      reads = GetVirtualAccount, ListBanks, ResolveAccount, VerifyTransfer,
              ListTransactions, VerifyTransaction
  ELSE: run fn exactly once — writes = ProvisionVirtualAccount,
      RegisterBeneficiary, and InitiateTransfer (transfers NEVER retry blindly)
  breaker.Record(success = !countsAsProviderFailure(err))
countsAsProviderFailure: nil→false; non-ProviderError→true; pre-submission→false;
  kinds {unavailable, ambiguous, timeout, rate_limited}→true; else false
  // business rejections (invalid request, insufficient funds…) never open the circuit
classifyRetry: only ProviderErrors with Retryable() kinds retry; unclassified never retries
adapter signals AuthorizationSatisfied()/IdentityRequired() are forwarded
  (defaults: satisfied=true, identity-required=false)
```

Per-operation breaker categories (independent — an open transfer breaker
never blocks verification or webhooks): `virtual_accounts`,
`virtual_account_lookup`, `bank_directory`, `account_resolution`,
`beneficiary_registration`, `transfer_initiation`, `transfer_verification`,
`transaction_listing`, `transaction_verification`, `health`.

Production wiring (`app.New`): Paystack always registered (wrapped) as the
default; Monnify registered only when API key + secret + contract code are
all configured. Startup fails if the default provider lacks banks, virtual
accounts, transactions, or webhooks; a missing beneficiary registrar is
tolerated at startup (nil + warning — Monnify has no recipient concept) and
fails closed at call time.

### 11.5 Paystack adapter (declares all 12 capabilities)

Client core: bearer-secret calls to `PAYSTACK_BASE_URL` (default
`https://api.paystack.co`, 20s timeout), 1 MiB body cap, envelope
`{status, message, data}`; non-2xx or `status:false` → API error carrying
status code, message, and any `Retry-After` (seconds or HTTP-date).
Error translation: disabled → unavailable; HTTP class per §11.2; a
`200 + status:false` is **ambiguous** (never an authoritative rejection —
message text is never used to fail over); `400/422` mentioning
insufficient balance/funds → `insufficient_funding`; context deadline →
timeout; anything else → ambiguous.

Operations used:

```
ListBanks: GET /bank?country=nigeria&currency=NGN (verbatim mapping)
ResolveAccount: GET /bank/resolve?account_number&bank_code
ProvisionVirtualAccount: POST /customer {email, first, last, phone?} then
  POST /dedicated_account {customer: code, preferred_bank?}; empty account
  number → terminal error. (BVN/NIN is NEVER sent to Paystack; no
  provider_account_reference is returned — attribution key is the number.)
GetVirtualAccount(customerCode): GET /customer/{code} → nested dedicated_account
RegisterBeneficiary: POST /transferrecipient {type:"nuban", name, account
  number, bank_code, currency:"NGN"} → recipient_code (domain "nuban")
InitiateTransfer: POST /transfer {source:"balance", amount:<kobo as decimal
  string>, recipient, reason, reference} → normalized result (raw kept)
VerifyTransfer: GET /transfer/verify/{reference}
ListTransactions: GET /transaction?status=success&from&to&page&perPage (deposit discovery)
VerifyTransaction: GET /transaction/verify/{reference} → channel, receiver
  account/bank, sender evidence, narration, paidAt
FetchBalances (routing funding only): GET /balance → per-currency kobo balances
CheckHealth: cheap authenticated ListBanks; disabled → unavailable
Webhook: X-Paystack-Signature must equal hex(HMAC-SHA512(secret, body)),
  constant-time; normalization maps charge.success→deposit.success and
  transfer.* verbatim, eventID = event+":"+reference (or reference alone)
```

### 11.6 Monnify adapter (all capabilities EXCEPT beneficiary_registration)

Auth: `POST /api/v1/auth/login` with Basic base64(apiKey:secretKey);
token cached until 1 minute before its stated expiry (fallback 1h); one
automatic re-login + resend on a 401. Enabled iff API key + secret are set.
Sandbox host `https://sandbox.monnify.com`; production URL in production.

Envelope failures classify **only by response code, never message text**:
`D04` (insufficient wallet balance) → `insufficient_funding`; `D06` (IP not
whitelisted) → `invalid_request`; everything else — including `D05`
reference-already-used and `D07` duplicate-amount — → **ambiguous** (a prior
submission may exist: verify, never fail over). Invalid JSON → ambiguous.

Operations used:

```
ProvisionVirtualAccount: accountReference = "paysplit-"+email (deterministic);
  name = "PaySplit/<first last>" (email if empty); preferred bank only if it
  is a short alphanumeric slug, else getAllAvailableBanks:true
  IF identity type is not bvn/nin → local pre-submission invalid-request error
    (before any network call: Monnify reserved accounts require BVN/NIN)
  POST /api/v2/bank-transfer/reserved-accounts
  ON ambiguous error (response may have been lost after creation): fetch the
    reserved account by the deterministic reference; if it exists with a
    number, return it; else surface the original ambiguous error
  GetVirtualAccount: by accountReference (carried in the customer-code slot)
ListBanks: GET /api/v1/banks (country hardcoded "Nigeria" by the adapter)
ResolveAccount: GET /api/v2/disbursements/account/validate?accountNumber&bankCode
InitiateTransfer: requires destination number+bank (→ pre-submission error if
  absent) and a source account (request or MONNIFY_SOURCE_ACCOUNT_NUMBER,
  else pre-submission error); POST /api/v2/disbursements/single
  {amount: exact naira decimal, reference, narration, destination*, currency NGN}
  Statuses: SUCCESS|COMPLETED→success; FAILED|EXPIRED→failed; REVERSED→reversed;
    PENDING|PENDING_AUTHORIZATION|AWAITING_PROCESSING|IN_PROGRESS|
    OTP_EMAIL_DISPATCH_FAILED→processing; else unknown
VerifyTransfer: GET /api/v2/disbursements/single/summary?reference=
ListTransactions: requires accountReference (else invalid-request);
  GET /api/v1/bank-transfer/reserved-accounts/transactions
  per payment: reference=paymentReference, amount=amountPaid||amount,
    status PAID|OVERPAID→success, FAILED|EXPIRED|REJECTED→failed, REVERSED→reversed,
    PENDING|PARTIALLY_PAID→pending
VerifyTransaction: GET /api/v2/merchant/transactions/query?paymentReference=
  (unparseable amount → ambiguous); accountReference from product.reference
GetWalletBalance (funding only): GET /api/v2/disbursements/wallet-balance
  ?accountNumber= (source account fallback) → available/ledger kobo
CheckHealth: login succeeds → healthy
```

**MFA modelling:** `MONNIFY_MFA_ENABLED` (default `true`) → adapter reports
`AuthorizationSatisfied() = !MFAEnabled`: while MFA is on, Monnify is never
eligible for unattended automatic payouts (PaySplit never submits OTPs);
`PENDING_AUTHORIZATION` normalizes to non-terminal `processing`, so funds
stay reserved. `IdentityRequired() = true` (§9.1).

**Webhooks:** `Monnify-Signature` = hex HMAC-SHA512(secret, body). Unsigned
deliveries are accepted **only** when `MONNIFY_ALLOW_UNSIGNED_SANDBOX_
WEBHOOKS=true` AND the environment is not production (config validation
independently rejects that flag and sandbox URLs in production).
Normalization maps `SUCCESSFUL_TRANSACTION`→`deposit.success` and
disbursement outcomes by substring; reference from
payment/transaction/reference fields; event id from transaction/payment
reference, else a body-hash fallback.

---

## 12. Routing, failover, funding, and resilience internals

*Transliterates `internal/payment/routing/*`, `internal/resilience/*`,
descriptor assembly in `internal/app/app.go`.*

### 12.1 Routing safety invariant

The decision is made and **persisted before any network call**; a submitted
attempt is owned by its provider forever; **automatic failover happens only
after a proven pre-submission rejection** — an ambiguous, MFA-pending,
processing, reversed, contradictory, or even authoritatively-failed
post-submission outcome never resubmits automatically. Automatic failover
is **disabled by default** (`ROUTING_AUTO_FAILOVER_ENABLED=false`), and
config flags alone never make a provider eligible.

### 12.2 Provider descriptors (inputs assembled at decision time)

For primary, secondary, and every registered provider: registered?,
capabilities, health status, currencies `["NGN"]`, `BankSupportKnown=false`
(a static bank set is never invented), transfer-enabled flag (+auto-failover
interaction), sandbox?, beneficiary mode (`recipient_code` for Paystack,
`explicit_destination` for Monnify), priority (primary 0, secondary
`ROUTING_SECONDARY_PRIORITY`=100, others 100), authorization-satisfied
(Monnify: `!MONNIFY_MFA_ENABLED`), breaker state for `transfer_initiation`,
persisted admin-disabled flag, and verified status re-derived from evidence
(§12.4). Funding: a provider-fetched snapshot (Paystack `/balance` first NGN
entry; Monnify wallet balance) refreshes through a freshness cache —
provider-retrieved data outranks stored snapshots, and its failure falls
back to the last cached snapshot (whose age is then judged stale) — merged
with stored snapshot, reserved-since-verification total, configured
per-transfer fee and minimum buffer.

### 12.3 Eligibility (`routing.Evaluate` / `evaluateOne`)

`Evaluate` first: if the intent already has a provider → select it
(`existing_attempt_owned`, evaluate the rest for audit only — never move a
submitted attempt). If a previous outcome exists: classify it (§12.3.1);
if failover is not allowed → no selection; if attempts exceed
`ROUTING_MAX_FAILOVER_ATTEMPTS` (default 1, validated 0–2) → no selection.
Then order candidates (primary first, then by priority, name tiebreak;
failback deferral may reorder, §12.3.2), evaluate each, and pick the first
eligible. In failover context the original provider is excluded. Reasons:
`primary_selected`, `primary_reselected`, `secondary_selected_pre_submission`,
`secondary_failover`, `failback_deferred`, or `no_eligible_provider`.

**Per-provider eligibility** (non-primary = strict; accumulates *all*
failing reason codes; eligible iff none):

```
not registered / not configured / not enabled / admin-disabled →
  not_registered | not_configured | provider_disabled | admin_disabled
transfer flag off → transfer_disabled
strict AND verification required (forced true) AND not verified → unverified
missing requested capability → missing_capability
health: unavailable → health_unavailable (any provider);
  unknown → health_unknown (strict only); healthy|degraded|unset → pass
breaker open → circuit_open (half-open passes)
sandbox-only mode with a non-sandbox provider → sandbox_only_violation
currency not NGN-supported → unsupported_currency
amount ≤0 or outside configured min/max → amount_out_of_range
bank gate: verified mapping for this provider OR a recipient code proven to
  belong to this provider → pass; else (BankSupportKnown is false in
  production wiring) → bank_unverified
beneficiary shape incompatible → beneficiary_incompatible
  recipient_code mode needs a recipient code from THIS provider (never send
  another provider's code); explicit_destination needs number+bank+name;
  either = own code first, else a complete explicit destination
requires authorization (Monnify MFA) and none satisfied → authorization_required
funding check (§12.3.3), blocking for strict providers
```

#### 12.3.1 Outcome classification and the failover gate

Checked in this exact order — authorization words (`AUTHORIZATION|OTP|MFA`
in the raw status) win even over pre-submission:

```
contradictory → unknown
raw status mentions AUTHORIZATION/OTP/MFA → awaiting_authorization
pre-submission (flag or state rejected_before_submission) → pre_submission_rejected
transfer status: success→success; failed→terminal_failure; reversed→reversed;
  processing|pending→processing
error kind: invalid_request|insufficient_funding|unsupported|authentication|
  terminal → terminal_failure; ambiguous|timeout|unavailable|rate_limited →
  ambiguous_outcome; circuit_open → pre_submission_rejected
attempt state: succeeded→success; failed→terminal_failure; reversed→reversed;
  processing|submitted→processing; unknown→ambiguous_outcome; else unknown

FailoverAllowed: pre_submission_rejected → ALLOWED (the only case);
  everything else → denied with its reason — including terminal_failure:
  "post_submission_terminal_no_automatic_failover"
```

#### 12.3.2 Failback hysteresis

Under the engine lock per evaluation: the primary counts as healthy only
when health == `healthy` AND its transfer breaker is not open (degraded
does not count). Continuous-healthy start is remembered; any unhealthy
observation marks `wasSkipped` (never cleared for the engine's lifetime).
If `ROUTING_RECOVERY_STABLE_PERIOD` (default 2m) > 0 and primary was skipped
and has been continuously healthy for less than the period, the primary is
ordered **behind** the others for new selections (`failback_deferred`);
eligibility still gates — an ineligible secondary means the primary is
selected anyway. Existing attempts are never moved.

#### 12.3.3 Funding check (`CheckFunding`)

```
IF snapshot unknown: strict → blocking "funding_unknown";
  primary → pass for now (the provider's own rejection will decide)
IF strict AND source is not provider_api → blocking "funding_unverified_source"
   (operator-entered balances NEVER authorize failover)
currency mismatch → blocking
verified_at older than ROUTING_FUNDING_FRESHNESS (default 10m) → blocking "funding_stale"
   (known-but-stale blocks the primary too)
available − reserved − fee < amount + minimum buffer → blocking "funding_insufficient"
ELSE sufficient
```

Manual funding snapshots (`POST /admin/routing/funding-snapshots`) are
stored with source `operator_manual:<actor>` — they inform the primary path
and expiry, but by the rule above can never alone authorize failover.

### 12.4 Verification evidence and admin routing controls

`provider_verification_evidence` is append-only; a provider is verified for
transfers only when the **latest** evidence for
(provider, its actual environment, `transfer_initiation`) is
`result=passed` with non-empty method + evidence reference and not expired.
The legacy boolean flag is display-only. Admin endpoints (all behind admin
auth; none can force failover or move a submitted attempt):

```
GET  /admin/routing/status        engine config + all provider descriptors (503 if unconfigured)
GET  /admin/routing/decisions     recent decisions (optional ?intent_id= filter)
GET  /admin/routing/decisions/{id}
GET  /admin/routing/failovers     decisions only where decision=failover
GET  /admin/routing/queued-payouts  intents created|submitted|processing|unknown (no account numbers)
GET  /admin/routing/unresolved    counts of unknown/submitted/processing intents + open discrepancies
POST /admin/routing/providers/{provider}/disable   {reason?} → admin-disabled on
POST /admin/routing/providers/{provider}/enable    → admin-disabled off
     (enable does NOT verify, credential, or transfer-enable anything)
POST /admin/routing/providers/{provider}/verify    {result, environment, capability, method,
     evidence_ref, verified_at?, expires_at?}:
     bare {"verified":true} → 400 evidence_required (a boolean can never verify)
     {"verified":false} → legacy path: record admin-revocation evidence (result failed)
     otherwise all of result/environment/capability/method/evidence_ref are
     required and validated; the evidence row is appended and
     scope_valid reports whether routing now treats the provider as verified
POST /admin/routing/funding-snapshots  {provider?, currency="NGN", available_kobo?, fee_kobo?}
     → stores an operator-manual snapshot (§12.3.3); 201
```

### 12.5 Circuit breakers, retries, health (`internal/resilience/*`)

**Breaker state machine** (per provider+operation; defaults 5 failures →
open, 2 successes → closed, 30s recovery, 1 half-open probe; only
availability failures count, per §11.4):

```
closed: Allow always. Record(success): success→failures=0;
  failure→failures++; at threshold → open (opened_at=now, counters reset)
open: Allow=false until now ≥ opened_at+recovery → half_open (probes reset)
half_open: Allow while in-flight probes < max. Record: success→successes++;
  at threshold → closed. failure → open again immediately
State() observation may itself flip open→half_open after the recovery period
```

**PostgreSQL-shared store** (`circuit_breaker_state`, one row per
provider+operation): all operations are atomic compare-and-swap updates
executed with a fresh 2s-timeout context; a store error falls back to the
local in-memory breaker (a coordination outage never wedges provider calls).
Transitions are mirrored locally, recorded in metrics, and warn-logged —
shared across API/worker instances.

**Retry policy** (read-only ops only, §11.4): max 3 attempts (configurable);
backoff from 500ms doubling (factor 2, jitter ±20%, cap 10s per delay, 30s
total budget, token budget 10 replenished on success). A provider
`Retry-After` overrides the computed delay entirely. Exhaustion returns the
**last error unchanged** — it is never converted into a confirmed failure.
Unclassified errors never retry.

**Health monitor**: probes each provider (through the wrapper's bypass) at
the configured interval (default 2m, 10s probe timeout), caching results
for 60s. First consecutive failure → `degraded`; second → `unavailable` →
healthy on success. Capability availability is tracked separately from
connectivity health. A failed probe never stops the process — it only
feeds routing eligibility and alerts.

**Metrics** are in-memory counters per provider+operation (requests,
successes, failures, latency, retries, budget exhaustions, breaker
transitions, unknown payment outcomes) — no payload or customer data.

---

## 13. Webhooks (durable), the job queue, and the worker

*Transliterates `internal/webhook/*`, `internal/worker/*`,
`internal/app/app.go:NewRunner`, `cmd/worker/main.go`.*

### 13.1 Webhook ingestion — acknowledge only after the commit

```
POST /v1/webhooks/paystack (X-Paystack-Signature) / monnify (Monnify-Signature):
  verify the signature (§11.5/§11.6) → else 401 invalid_signature
  parse enough to identify the event (Paystack: event + data.reference;
    Monnify: normalized event) → else 400 invalid_payload
  eventID = Paystack: (data.id≠0 ? "<event>:<reference>" : reference)
            Monnify: transaction/payment reference, else "monnify:sha256:<hash>"
  IN ONE TRANSACTION:
    INSERT webhook_events{provider, event_id, type, sha256(body), payload,
      status:processing} ON CONFLICT (provider, event_id) DO NOTHING
    IF the row already existed → commit as a no-op (duplicate delivery) and ack 200
    enqueue process_webhook | process_monnify_webhook {event_id}; link job_id on the event
  return after commit → 200 {"received":true}
  (other errors → 500 webhook_failed, inviting provider retry; nothing is acked unstored)
```

### 13.2 Webhook processing (worker jobs)

```
load the stored event; provider mismatch → return nil (no-op success)
IF status == processed → return nil            // idempotent: never re-apply financial effects
IF attempts ≥ JOB_MAX_ATTEMPTS (default 5) → mark failed "attempt cap reached"; return
re-parse/renormalize the STORED payload; invalid → mark failed + return error
apply by type:
  deposit success → processCharge / handleDeposit (below)
  transfer.success|failed|reversed → payout.HandleTransferEvent(ref, status, reason)
      (Monnify: the provider-scoped variant; ownership enforced inside)
  anything else → reversal-like types raise an unverified-reversal incident only;
      default: log ignored; return nil
err = apply(...)
  err != nil → mark failed with the error (attempts+1), log, return err    // job retries
  err == nil → mark processed (error cleared, processed_at set)
```

**Paystack `charge.success` attribution** — every attribution failure path
records a deduplicated discrepancy and marks the event *processed* with
**no credit** (except an invalid amount and verification/network errors,
which propagate for job retry):

```
amount ≤ 0 → invalid payload error (job fails/retries)
user = by customer.email; unknown → log, return nil
IF channel present and != dedicated_nuban → discrepancy non_salary_payment; return
IF channel or receiver missing:
    VerifyTransaction(reference) — error → propagate (retry, no credit)
    nil / not-success / amount mismatch → discrepancy verification_mismatch; return
    currency ≠ NGN → discrepancy unsupported_currency; return
    adopt the verified channel/receiver; fill sender-evidence gaps from it
IF channel != dedicated_nuban → non_salary_payment; return
IF receiver empty → missing_attribution; return
IF receiver != the customer's active Paystack account number → unmatched_deposit; return
RecordDeposit(paystack, user, amount, reference, paidAt, raw, evidence snapshot)   // §9.2
```

**Monnify deposit** mirrors this: verify by payment reference; status/
amount/currency agreement with the event; event-vs-verified account
reference agreement; owner resolved by `(monnify, accountReference)` —
unknown owner → `unmatched_deposit`; then `RecordDepositFrom` (§9.2).

**Recovery:** every minute, `RequeueStale` re-enqueues `processing|failed`
events older than 10 minutes that still have attempts left and no
queued/running job. Admin replay (`POST /v1/admin/webhooks/{id}/replay`)
refuses already-processed events (→409) rather than re-driving financial
effects; `GET /v1/admin/webhooks` lists the latest 100.

### 13.3 The durable job queue (`internal/worker`)

PostgreSQL-backed, one table (`jobs`) + append-only `job_events`.

```
Enqueue(type, payload, runAt): INSERT (runAt zero → now); usable inside any caller's tx
Claim(workerID, lease):   // atomic, SKIP LOCKED
  WITH next AS (SELECT id FROM jobs WHERE status='queued' AND run_at≤now
                ORDER BY run_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
  UPDATE … SET status=running, locked_by=workerID, lease_expires_at=now+lease,
    heartbeat_at=now, attempts+1, fencing_token+1
  RETURNING the job; none → no work
Heartbeat / Complete / Fail: all fenced by (id, status=running, locked_by=worker,
  fencing_token) — 0 rows affected → ErrLeaseLost (a newer owner has taken over)
  Fail: if attempts ≥ max_attempts → dead; else queued with run_at = now +
    jittered backoff (5s doubling per attempt, cap 10m, +0–20% jitter);
    last_error recorded (truncated 1000 chars). Fail NEVER sets a "failed" status.
ReclaimStale: running jobs past lease expiry (FOR UPDATE SKIP LOCKED) →
  dead if attempts exhausted else queued; fencing_token bumped so the old
  worker's completion writes affect 0 rows; a lease_reclaimed event is recorded
Dead-letter admin: GET /v1/admin/jobs (dead jobs); POST …/{id}/requeue resets
  attempts=0, status=queued, fencing+1, records dead_letter_requeued → 202
```

**Runner** (`Runner.Run/RunOnce`): `concurrency` goroutines poll (default
1s). Per job: look up the handler (missing → fail the job); start a heartbeat
loop (default every 20s against a 1m lease; a lost lease fences writes but
does not cancel the handler); run the handler with a context bounded by the
drain timeout and nested job timeout (default 10m), recovering panics into
job failures; write completion with a detached 10s context so shutdown
cannot lose a finished job's outcome; on shutdown, stop claiming and wait
up to the drain timeout (default 30s) for in-flight handlers.

### 13.4 Registered job types (`app.NewRunner`)

| Job type | Payload | Does |
|---|---|---|
| `classify_salary_deposit` | `{deposit_id}` | Enrich evidence (§9.5); then evaluate reversal evidence on the verified record: verified → apply reversal (§9.8); incident → discrepancy only |
| `process_salary_deposit` | `{deposit_id}` | credit + gated distribution (§9.3) |
| `process_payout` | `{payout_id, manual_retry?}` | process one payout (§10.3/§10.4); manual flag only from §10.6 |
| `process_webhook` | `{event_id}` | Paystack event (§13.2) |
| `process_monnify_webhook` | `{event_id}` | Monnify event; registered only when Monnify is configured |
| `run_schedule` | `{schedule_id}` | one schedule occurrence (§9.9); insufficient/suspended/drift → warn + deduped skip notification, return nil |

### 13.5 Worker process loops (`cmd/worker`, all intervals configurable)

```
scheduler goroutine: every SCHEDULER_INTERVAL (30s) → Scheduler.RunDue(ctx, 50)
maintenance goroutine (single select over tickers; first fire after one interval):
  every 30s   → Notifications.DeliverPending(ctx, 50, JOB_MAX_ATTEMPTS)
  every 30s   → Queue.ReclaimStale(ctx, 50)
  every cfg.ReconciliationInterval (5m) → Payout.ReconcilePayouts(ctx, 50)
  every 1m    → Webhooks.RequeueStale(ctx, now−10m, 50)
  every cfg.ProviderHealthInterval (2m) → CheckProviders (probe each provider once, deduped)
  every 1m    → OpsAlerts.Evaluate(ctx, OpsSnapshot(ctx))
  every cfg.DepositReconcileInterval (10m) →
      Payout.VerifyDepositReversals(ctx, 50)   // §9.8
      Payout.ReconcileDeposits(ctx, 100)       // §9.4
main goroutine: runner.Run(ctx) until SIGINT/SIGTERM, then drain and exit
```

Startup is identical for both binaries (§3 + `internal/app.New`): load
config → open pool → migrate if enabled → seed system accounts → wire all
services → serve/run until the signal context ends.

---

## 14. Notifications, operational alerts, admin health, audit tooling

*Transliterates `internal/notification/*`, `internal/opsalerts/*`,
`internal/app/health.go`, `cmd/payout-audit/main.go`.*

### 14.1 Notifications (store-then-send; table `notifications`)

```
Notify(q, userID?, type, recipient, subject, body): INSERT status=pending (channel=email) → id
NotifyDeduped(…, dedupeKey): INSERT … ON CONFLICT (dedupe_key) DO NOTHING
  (partial unique index, migration 00014); conflict → load existing, created=false
Templates: split_result, payout_result (also a deduped variant), email_verification,
  password_reset, kyc_status — bodies formatted with money helpers ("NGN 1234.00")
Immediate flows (verification/reset/KYC-status): Notify then Deliver now; errors propagate/logged per caller
Deliver(id):
  IF already sent → return nil                      // idempotent
  err = sender.Send(from, recipient, subject, body)
  IF err → mark failed (attempts+1, error kept; mark error itself ignored); return err
  ELSE mark sent (attempts+1, error cleared)        // provider reference stays NULL by design
DeliverPending(limit, maxAttempts): status ∈ {pending, failed} AND attempts < max,
  oldest first; per item Deliver; failures warn-logged and skipped over; return sent count
```

**Senders** (selected by `EMAIL_PROVIDER`): `log` (dev; logs headers only —
never the body, which may hold tokens — and always "succeeds", so rows mark
sent although nothing was emailed), `smtp` (dial → STARTTLS when advertised
→ auth if configured → envelope → DATA with plain-text headers; missing host
→ error), `resend` (`POST https://api.resend.com/emails` with bearer key;
non-2xx → error with a capped body excerpt; missing key → error). A
dedupe-keyed notification emitted twice is stored (and therefore sent) once.

### 14.2 Operational alerts (`internal/opsalerts`)

```
Record(kind, severity, entity, message):
  INSERT … ON CONFLICT (kind, entity) WHERE status='open'
    DO UPDATE occurrence_count+1, last_seen_at=now, message=new
  RETURNING inserted?
  IF newly inserted → log error operational_alert_fired AND dispatch:
      IF OPS_ALERT_WEBHOOK_URL set: POST JSON {alert_id, kind, severity, entity,
        message, fired_at} (5s timeout); transport/non-2xx → log dispatch_failed
  ELSE log warn operational_alert_repeated
ResolveByKindEntity / Resolve(id): open alert → resolved (actor recorded)
```

**Evaluator** (worker, every 1m): builds conditions from the ops snapshot;
active conditions `Record`, inactive ones auto-resolve under
`system:evaluator`. Conditions: database down (critical); per provider
health `unavailable` → critical, `degraded` → warning (both auto-resolve
when healthy); intents stuck `unknown|submitted` >15m (critical);
open critical discrepancies (critical); provenance drift users >0 (critical);
queue backlog >1000 (warning); any dead-letter jobs (warning); >10 failed
webhooks in the last hour (warning); latest payout/deposit reconciliation
run failed (critical, per kind); funding snapshot older than 1200s (warning,
per provider — only evaluated when automatic failover is enabled). Alerts
carry kind/severity/entity/message/counts only — no secrets or payloads.
Admin: `GET /v1/admin/alerts`, `POST /v1/admin/alerts/{id}/resolve`.

### 14.3 Admin health snapshot (`GET /v1/admin/health`, admin only)

Always 200 with counts and ages only (no account/identity/payload data);
sections silently degrade on query errors: database {ok, pool stats,
migration version}; queue {jobs by status, oldest-queued age}; providers
{name, health, breaker states for `transfer_initiation`/`virtual_accounts`};
intents by state; webhooks {pending, failed last hour}; latest
reconciliation per kind; discrepancies {open total, open critical}; funding
per provider {verified, known, age, stale vs freshness window};
salary-identification (when wired) {effective suspended = env OR DB, DB
read error ⇒ suspended **true**, sender-key-configured boolean only,
classification counts, provenance bucket sums, drift-user count}; alerts
{open total, open critical}; `generated_at`. The worker's evaluator reuses
the same snapshot builder without identity data.

### 14.4 Read-only payout audit tool (`cmd/payout-audit`)

```
open the DB (NO migrations); list up to 500 failed payouts
Paystack client only. FOR each, print one JSON line:
  {payout_id, reference, provider, local_status, provider_reference?,
   transfer_code?, provider_status?, potentially_ambiguous, detail?}
  ref = provider_reference or reference
  IF Paystack not configured → potentially_ambiguous=true,
    "provider not configured; outcome cannot be verified"
  ELSE VerifyTransfer(ref):
    error → potentially_ambiguous=true, "provider lookup failed (<class>); …"
    ok → provider_status; potentially_ambiguous iff status ∈ {success, pending,
      processing, otp} → "provider may have transferred funds although the
      local payout is failed; manual review required"
The tool NEVER writes anything.
```

---

## 15. End-to-end scenarios (the flows composed)

**A. First payday.** Register (§4.2) → verify email → BVN demographics
(synthetic sandbox data awards Tier 1) → liveness session + BVN face-match
with the session id → Tier 3 (§5) → add a beneficiary (resolved + registered
+ mapped, §7) → create split rules, e.g. 20% savings + ₦50,000 fixed to the
beneficiary, preview (§8) → `POST /v1/payments/virtual-account` (Tier ≥2
evidence checked, §9.1) → employer pays the dedicated account →
`charge.success` webhook is stored and acked (§13.1) → worker verifies it
is a `dedicated_nuban` credit to your account and records the deposit
unconfirmed; the classify job snapshots sender evidence (§13.2) → you
`confirm-salary` (§9.5.1) → distribution job runs the rules: savings move
inside the ledger, beneficiary share reserves funds and enqueues a payout
(§9.3, §10.2) → payout intent+attempt persisted, Paystack transfer
submitted (§10.3) → `transfer.success` webhook (or reconciliation) completes
it: settle, notify (§10.5).

**B. Scheduled split.** A monthly schedule comes due: `RunDue` claims and
advances it atomically (§9.9); the job spends only identified, unconsumed
funds (deficit-netted, payroll-scoped if configured), or skips with a
once-per-day deduped notification. Unconfirmed money is never substituted.

**C. Ambiguous payout.** The transfer call times out: the error is
ambiguous → PaySplit verifies with the same provider/reference; if that
also fails, the intent is `unknown` with funds reserved (§10.3). Reconciliation
keeps asking the *same* provider; only an authoritative terminal answer
settles or releases — the money is never resubmitted on a guess, and an
admin sees the stuck intent in routing/ops surfaces (§12.4, §14.3).

**D. Provider outage + failover (when enabled).** The primary's circuit
opens (or its funding goes stale): new payouts evaluate the secondary —
eligible only with transfer evidence, a verified bank mapping or recipient
proof, fresh provider-sourced funding, healthy status, and closed breaker
(§12.3). A proven pre-submission rejection loops to re-evaluation; anything
post-submission never crosses providers automatically. When the primary is
continuously healthy for the stable period, new payouts fail back to it
(§12.3.2).

**E. Reversal after spending.** The provider reports the salary credit
reversed (verified via the transaction API, §9.8): the wallet is debited up
to its available balance, provenance takes identified→unconfirmed→deficit
in that order, and while the deficit persists automatic/scheduled
distribution blocks (crediting and manual execution continue) until future
confirmed salary covers it (§9.5.1 `cover`).

---

## 16. Runtime topology (deployment in one page)

**Dockerfile:** two-stage — `golang:1.26-alpine` builds static
(`CGO_ENABLED=0`, trimmed) `/out/api` and `/out/worker`; runtime is
distroless `static-debian12:nonroot`, both binaries in `/app`, non-root,
`EXPOSE 8080`, entrypoint `/app/api` (worker deployments override it).

**docker-compose.yml:** `postgres:16-alpine` (5432, named volume, healthcheck),
`mailpit` (SMTP 1025 / UI 8025), and `api` + `worker` from the Dockerfile
(512M limits, restart unless-stopped, wait for healthy postgres). `.env`
supplies secrets; compose overrides `DATABASE_URL` to the postgres service
and forces `EMAIL_PROVIDER=smtp` → mailpit. Concurrent auto-migration is
serialized by the advisory lock (§1.3).

**render.yaml (proposed, not deployed):** free web service `paysplit-api`
(Docker, `/readyz` healthcheck, `AUTO_MIGRATE=true`, generated JWT/refresh/
HMAC secrets, production env, Resend) + a starter worker (`/app/worker`,
`AUTO_MIGRATE=false`, secrets copied from the web service) + free Postgres
16 whose connection string is injected as `DATABASE_URL`. On the free tier
the minimum is the web service alone — jobs then run only while a worker
process is up.

**scripts/:** `backup-postgres.sh` (resolves `DATABASE_URL` without printing
it, `pg_dump` to a timestamped `.sql` + verified `.sha256`, locked-down
permissions) and `restore-postgres.sh` (refuses to restore into the primary
URL from `.env`, verifies the checksum, restores with `ON_ERROR_STOP`);
`simulate_paystack_webhook.sh` (signs a synthetic `charge.success` with
HMAC-SHA512 and POSTs it — a purely local simulation still cannot credit
until the provider transaction verifies).

**Makefile:** `build`, `test`, `race`, `vet`/`lint`, `run-api`/`run-worker`
(load `.env`, then `go run`), `docker-up`/`docker-down`; `migrate` is
echo-only because migrations auto-run at startup.

**Testing shape (for orientation):** 305 test functions run against an
embedded PostgreSQL and faithful fake providers — no keys, no external
calls (`go test ./...`). CI (`.github/workflows/ci.yml`) runs
gofmt/vet/build/test, race subsets, gitleaks, and govulncheck.
