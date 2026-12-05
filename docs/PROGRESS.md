# Progress and acceptance status

Last updated: 2026-12-05

## Implemented

- [x] Go module, modular layout, composition root (`internal/app`)
- [x] Config from environment with production validation
- [x] Structured logging (`slog`), request IDs, access logs, panic recovery
- [x] PostgreSQL schema (goose migrations) + append-only triggers
- [x] Registration, login, JWT access tokens, rotating refresh tokens,
      reuse detection, logout, email verification, password reset
- [x] Argon2id password hashing
- [x] KYC NIN/BVN + face match + liveness via Bytid, signed webhooks, state machine, tier limits
- [x] Collection/savings wallets, statements, receipts
- [x] Beneficiary CRUD, bank directory, account resolution, transfer recipients
- [x] Split rules (fixed/percentage/savings, priority, activation, conflict checks)
- [x] Deterministic split engine with conservation invariants
- [x] Double-entry ledger with immutability, reversals and reconciliation
- [x] Paystack client: banks, resolve, customer, dedicated account, recipient,
      transfer, transfer verification, transaction verification
- [x] Signed Paystack/Bytid webhooks with event deduplication
- [x] Salary deposit processing and automatic split execution
- [x] Payout reservation, transfer, settlement, failure reversal, retry
- [x] Provider reconciliation loop
- [x] PostgreSQL job queue (`SKIP LOCKED`), exponential backoff, dead letters
- [x] Monthly/weekly/biweekly schedules with duplicate-safe claiming
- [x] Notification outbox (log/SMTP/Resend) with retries
- [x] Admin ledger reconciliation endpoint + role authorization
- [x] OpenAPI 3.1 spec (Redocly-validated)
- [x] Postman collection
- [x] Dockerfile, docker-compose, Render blueprint

## Tested (all passing)

```
go vet ./...          PASS
go test ./...         PASS
go test -race ./...   PASS
```

Coverage includes:

- split engine: fixed, percentage, mixed priority, savings, rounding,
  insufficient funds, determinism under shuffling, 2,000 randomized
  conservation cases
- password hashing, JWT claims/expiry/audience, refresh-token hashing
- Paystack client and HMAC-SHA512 webhook verification
- rate limiter, pagination, scheduler next-run math, KYC masks/limits
- integration (real embedded PostgreSQL + HTTP API + fake providers):
  - register/login/refresh rotation and reuse revocation
  - password reset revokes sessions
  - email verification single-use tokens
  - KYC BVN tier upgrade, Bytid face-match/liveness tiers, signed webhook, duplicate/expired-signature rejection
  - beneficiary lifecycle and cross-user ownership
  - split execution end-to-end (savings + payouts + statements/receipts)
  - duplicate salary webhook
  - concurrent deposit processing (single execution, single credit)
  - payout failure, wallet refund, ledger balance, retry success
  - unverified users blocked from disbursement
  - manual execution idempotency replay
  - split-rule percentage conflicts and beneficiary ownership
  - ledger unbalanced rejection, immutability trigger, reconciliation
  - scheduled split runs exactly once
  - admin-only reconciliation authorization
  - wallet ownership and unauthenticated rejection
  - virtual account provisioning idempotency
  - invalid Paystack webhook signature

## Externally blocked

- [ ] Live Paystack sandbox verification of dedicated-account bank availability
      and transfer OTP behaviour – requires account credentials.
- [ ] Live Bytid sandbox calls – requires a free `uvk_test_…` key from the
      Bytid dashboard. Client, sandbox determinism, webhook verification and
      error handling are implemented and unit/integration tested against a
      fake implementing the documented sandbox rules.
- [ ] Bytid webhook delivery to a public URL – requires deploying the API and
      registering `https://<host>/v1/webhooks/bytid` in the Bytid dashboard.
- [ ] Real transactional email delivery – requires SMTP/Resend credentials.
      Mailpit works locally via Compose.

## Deployed

- [ ] No live deployment was performed from this environment. `render.yaml` and
      `docs/DEPLOYMENT.md` are ready; deployment requires the owner's Render
      account and provider secrets.

## Operational notes

- `AUTO_MIGRATE=true` on the API only; migrations are advisory-locked.
- The worker runs schedules, jobs, notification retries and payout
  reconciliation.
- Admin role is granted deliberately in the database.
