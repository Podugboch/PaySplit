# API cURL Examples — Principal Journeys

Date: 2026-12-07. Verified against the registered routes
(`TestOpenAPIMatchesRouter` PASS; OpenAPI 3.1: `docs/openapi.yaml`).
**Every secret, token, BVN/NIN, and account number below is a
placeholder.** Base URL defaults to local development; replace with
your deployment origin (`https://<your-deployment>.example.com`) when live.

```sh
export BASE="http://localhost:8080"
export EMAIL="ada@example.com"
export PASSWORD="<your-password>"     # min length per PASSWORD_MIN_LENGTH (default 10)
```

## Conventions (apply to every journey)

- **Auth:** `Authorization: Bearer <access_token>` on all `/v1/*` routes
  except register/login/refresh/verify/reset and the signed webhooks.
- **Errors:** `{"error":{"code":"…","message":"…"}}` with codes such as
  `invalid_request`, `unauthorized`, `not_found`, `rate_limited`.
- **Pagination:** list endpoints accept `?limit=25&offset=0` (bounded,
  clamped server-side).
- **Idempotency:** money-moving POSTs (`/v1/payments/virtual-account`,
  `/v1/splits/execute`, `/v1/payouts/{id}/retry`) require/generated
  `Idempotency-Key: <unique-string>` — replays return the original result.
- **Rate limiting:** PostgreSQL-backed per-IP (auth/webhooks) and per-user
  (authenticated) fixed-window limiter (`RATE_LIMIT_RPS`/`RATE_LIMIT_BURST`);
  excess returns `429`.
- **KYC tiers:** Tier 0/1 cannot provision collection accounts or pay out;
  Tier ≥2 requires liveness-backed face-match evidence (see §3). Limits are
  enforced server-side per tier.

## 1. Register, login, refresh, profile

```sh
# Register (password must meet PASSWORD_MIN_LENGTH)
curl -s -X POST "$BASE/v1/auth/register" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\",\"first_name\":\"Ada\",\"last_name\":\"Okafor\"}"

# Login — capture tokens
curl -s -X POST "$BASE/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" \
  | tee /tmp/login.json
export ACCESS=$(jq -r .data.access_token /tmp/login.json)
export REFRESH=$(jq -r .data.refresh_token /tmp/login.json)
unset PASSWORD   # do not keep credentials in shell history longer than needed

# Authenticated calls
curl -s "$BASE/v1/users/me" -H "Authorization: Bearer $ACCESS"
curl -s -X PATCH "$BASE/v1/users/me" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d '{"phone":"+2348000000000"}'

# Refresh (rotating + single-use: replaying the old token is rejected)
curl -s -X POST "$BASE/v1/auth/refresh" -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"

# Logout (revokes the refresh session)
curl -s -X POST "$BASE/v1/auth/logout" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$REFRESH\"}"
```

Email verification / password reset (tokens arrive by email from the
configured sender — `log` prints locally, `smtp`/`resend` deliver):

```sh
curl -s -X POST "$BASE/v1/auth/resend-verification" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\"}"
curl -s -X POST "$BASE/v1/auth/verify-email" -H 'Content-Type: application/json' \
  -d '{"token":"<token-from-email>"}'
curl -s -X POST "$BASE/v1/auth/forgot-password" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\"}"
curl -s -X POST "$BASE/v1/auth/reset-password" -H 'Content-Type: application/json' \
  -d '{"token":"<token-from-email>","password":"<new-password>"}'
```

## 2. KYC: BVN/NIN → liveness → face-match

Demographics alone award **Tier 1**. Tier 3 (BVN) requires a passed,
owner-bound, single-use liveness session consumed by face-match.

```sh
# Demographic BVN check (authoritative record must match your profile)
curl -s -X POST "$BASE/v1/kyc/bvn" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"bvn":"<11-digit-bvn>","first_name":"Adaeze","last_name":"Okafor","dob":"1990-01-15"}'
# NIN equivalent: POST /v1/kyc/nin with {"nin":"<11-digit-nin>", ...}

# Create liveness session -> open data.url in a browser to complete it
curl -s -X POST "$BASE/v1/kyc/liveness/sessions" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d '{"redirect_url":"https://example.com/kyc-done"}' \
  | tee /tmp/liveness.json
export LIVENESS_ID=$(jq -r .data.liveness_session_id /tmp/liveness.json)
export LIVENESS_VERIFICATION_ID=$(jq -r .data.verification.id /tmp/liveness.json)
curl -s "$BASE/v1/kyc/liveness/$LIVENESS_VERIFICATION_ID" -H "Authorization: Bearer $ACCESS"

# Sandbox/test only: simulate an outcome (guarded; rejected in production):
# curl -s -X POST "$BASE/v1/kyc/liveness/$LIVENESS_VERIFICATION_ID/simulate" \
#   -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' -d '{"outcome":"passed"}'

# Face-match bound to the passed liveness session -> Tier 3 (BVN) / Tier 2 (NIN)
curl -s -X POST "$BASE/v1/kyc/bvn/face-match" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d "{\"bvn\":\"<11-digit-bvn>\",\"first_name\":\"Adaeze\",\"last_name\":\"Okafor\",\"dob\":\"1990-01-15\",\"liveness_session_id\":\"$LIVENESS_ID\"}"

curl -s "$BASE/v1/kyc/status" -H "Authorization: Bearer $ACCESS"
```

## 3. Collection account, wallets, beneficiaries

```sh
# Provision dedicated collection account (Tier ≥2 + bound identity required)
curl -s -X POST "$BASE/v1/payments/virtual-account" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -H "Idempotency-Key: va-$(uuidgen)" -d '{}'
curl -s "$BASE/v1/payments/virtual-account" -H "Authorization: Bearer $ACCESS"

# Wallets, history, statement, receipt
curl -s "$BASE/v1/wallets" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/wallets/<wallet-id>" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/wallets/<wallet-id>/transactions?limit=25" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/wallets/<wallet-id>/statement" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/wallets/<wallet-id>/receipts/<entry-id>" -H "Authorization: Bearer $ACCESS"

# Resolve a bank account name, then create the beneficiary
curl -s -X POST "$BASE/v1/beneficiaries/resolve" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"account_number":"<account-number>","bank_code":"058"}'
curl -s -X POST "$BASE/v1/beneficiaries" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Mother","bank_code":"058","bank_name":"<bank-name>","account_number":"<account-number>"}' \
  | tee /tmp/beneficiary.json
export BENEFICIARY_ID=$(jq -r .data.id /tmp/beneficiary.json)
curl -s "$BASE/v1/banks" -H "Authorization: Bearer $ACCESS"
```

## 4. Split rules and distribution

Amounts are integer **kobo** (₦1 = 100). Percentages are basis points
(10000 = 100%).

```sh
# Fixed ₦100,000.00 to a beneficiary
curl -s -X POST "$BASE/v1/split-rules" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"Mother fixed\",\"type\":\"fixed\",\"amount_kobo\":10000000,\"beneficiary_id\":\"$BENEFICIARY_ID\",\"priority\":1}"

# Percentage rule (1000 bps = 10% to a beneficiary) and savings rules
# ("type":"savings", no beneficiary_id) follow the same shape; preview first
curl -s -X POST "$BASE/v1/splits/preview" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d '{"amount_kobo":50000000}'

# Execute distribution for a credited deposit (worker performs payouts)
curl -s -X POST "$BASE/v1/splits/execute" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -H "Idempotency-Key: exec-$(uuidgen)" \
  -d '{"amount_kobo":50000000}'
curl -s "$BASE/v1/splits/executions?limit=25" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/payouts?limit=25" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/payouts/<payout-id>" -H "Authorization: Bearer $ACCESS"

# Schedules: frequency monthly (needs day_of_month 1-28) | weekly | biweekly;
# omit amount_kobo to distribute the whole collection balance
curl -s -X POST "$BASE/v1/schedules" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"frequency":"monthly","day_of_month":25}'
```

> Salary *in* has no user-facing curl: an external payer transfers to your
> dedicated account; Paystack/Monnify then POST signed webhooks (below).
> Locally you can simulate a Paystack charge with
> `scripts/simulate_paystack_webhook.sh`.

## 4b. Salary identification, provenance and suspension

A credited deposit is **held** until the owner decides. Paystack/Monnify do
not provide authenticated payroll-purpose evidence, so confirmation is
mandatory before automatic distribution; it classifies only and never
initiates payouts. Confirmation requires Tier ≥ 2.

```sh
# Inspect deposits and their classification state
curl -s "$BASE/v1/salary-deposits?classification_status=awaiting_confirmation&limit=25" \
  -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/salary-deposits/<deposit-id>" -H "Authorization: Bearer $ACCESS"

# Owner decision for one deposit
curl -s -X POST "$BASE/v1/salary-deposits/<deposit-id>/confirm-salary" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"create_payroll_source":true,"display_name":"ACME Ltd","narration_pattern":"salary"}'
curl -s -X POST "$BASE/v1/salary-deposits/<deposit-id>/confirm-non-salary" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' -d '{}'

# Payroll sources (sender account is fingerprinted server-side, never stored)
curl -s -X POST "$BASE/v1/payroll-sources" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"provider":"paystack","sender_account_number":"<account-number>","sender_bank":"058","display_name":"ACME Ltd"}'
curl -s "$BASE/v1/payroll-sources" -H "Authorization: Bearer $ACCESS"
curl -s -X PATCH "$BASE/v1/payroll-sources/<id>" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d '{"display_name":"ACME Payroll"}'
curl -s -X DELETE "$BASE/v1/payroll-sources/<id>" -H "Authorization: Bearer $ACCESS"

# Manual execution scoped to one deposit or payroll profile (optional fields)
curl -s -X POST "$BASE/v1/splits/execute" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -H "Idempotency-Key: exec-scoped-$(uuidgen)" \
  -d '{"amount_kobo":50000000,"salary_deposit_id":"<deposit-id>"}'

# Admin: provenance/drift status and the durable global suspension
curl -s "$BASE/v1/admin/salary-identification/status" -H "Authorization: Bearer $ACCESS"
curl -s -X PUT "$BASE/v1/admin/salary-identification/suspension" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"suspended":true,"reason":"incident hold"}'
curl -s -X PUT "$BASE/v1/admin/salary-identification/suspension" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"suspended":false,"reason":"incident resolved"}'
```

Suspension stops automatic and scheduled distribution only; deposit
crediting and manual owner execution continue. Verified reversals appear as
a visible provenance **deficit** (never assumed recoverable), which also
suspends automatic distribution until an explicitly confirmed deposit
covers it. This is owner-authorized routing, not fully autonomous salary
identification.

## 5. Webhooks (provider-to-PaySplit; not called by users)

```sh
# Paystack: HMAC-SHA256 signature in X-Paystack-Signature (secret = webhook secret)
curl -s -X POST "$BASE/v1/webhooks/paystack" -H 'Content-Type: application/json' \
  -H "X-Paystack-Signature: <hmac-sha256-of-body>" -d '<provider-event-json>'
# Monnify:  POST /v1/webhooks/monnify   (signature per Monnify docs)
# Bytid:    POST /v1/webhooks/bytid     (Bytid-Signature: t=...,v1=<hmac>)
```

Invalid signatures are rejected and nothing is stored; valid events are
deduplicated by provider event id, persisted, and processed asynchronously.

## 6. Admin (admin-role account required)

```sh
curl -s "$BASE/v1/admin/health" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/admin/ledger/reconciliation" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/admin/jobs?limit=25" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/admin/alerts" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/admin/routing/status" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/admin/providers" -H "Authorization: Bearer $ACCESS"
```

Full schemas, error codes, and every endpoint: `docs/openapi.yaml` and
`postman/PaySplit.postman_collection.json` (+ environment template
`postman/PaySplit.postman_environment.json` — import both, set
`baseUrl`, paste *your* tokens into the secret variables locally).

## 7. MFA & step-up (Phase 15)

```sh
# Enroll TOTP (password re-entry required). Response contains the
# otpauth_uri (show once to the user) and factor_id.
curl -s -X POST "$BASE/v1/auth/mfa/enroll-totp" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d '{"label":"Phone","current_password":"..."}'

# Activate with the first 6-digit code; recovery codes are returned ONCE here.
curl -s -X POST "$BASE/v1/auth/mfa/enroll-totp/verify" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d '{"factor_id":"<uuid>","code":"123456"}'

# Multi-stage login: POST /v1/auth/login may return
# {"data":{"mfa_required":true,"challenge":"<raw>","purpose":"login","ttl_seconds":300}}
# Complete it (no bearer token exists yet):
curl -s -X POST "$BASE/v1/auth/mfa/login/complete-totp" -H 'Content-Type: application/json' \
  -d '{"challenge":"<raw>","factor_id":"<uuid>","code":"123456"}'

# Operation-bound step-up for an approval decision:
# 1) GET the intent, compute/receive its hash (intent_hash) server-side.
# 2) POST /v1/auth/mfa/stepup/initiate {"operation_type":"salary.resume","operation_digest":"<intent_hash>","intent_hash":"<intent_hash>","intent_id":"<uuid>"}
# 3) POST /v1/auth/mfa/stepup/complete {"challenge":"<raw>","operation_digest":"<intent_hash>","intent_hash":"<intent_hash>","factor_id":"<uuid>","code":"123456"}
# 4) POST /v1/approvals/intents/<id>/approve {"reason":"reviewed"}
```
