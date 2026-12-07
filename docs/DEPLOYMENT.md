# Deployment

## Option A – Render blueprint (recommended free path)

[`render.yaml`](../render.yaml) defines:

- `paysplit-api` – Docker web service (free plan), health check `/readyz`
- `paysplit-worker` – Docker worker running `/app/worker`
- `paysplit-db` – free PostgreSQL 16

Steps:

1. Push the repository to GitHub (ask the owner before pushing).
2. In Render: **New → Blueprint**, select the repo.
3. Fill the `sync: false` secrets in the dashboard:
   - `PAYSTACK_SECRET_KEY`, `PAYSTACK_WEBHOOK_SECRET`
   - `BYTID_API_KEY` (`uvk_test_…` sandbox or `uvk_live_…`), `BYTID_WEBHOOK_SECRET` (`whsec_…`); `KYC_PROVIDER=bytid` and `BYTID_BASE_URL=https://api.bytid.com/v1` are preset in the blueprint
   - `RESEND_API_KEY` (email)
4. Set `CORS_ALLOWED_ORIGINS` to your frontend origin and `BASE_URL` to the
   service URL.
5. Deploy. The API runs migrations on boot (`AUTO_MIGRATE=true`); the worker has
   `AUTO_MIGRATE=false` and starts after the database exists.
6. Register provider webhooks:
   - Paystack dashboard → `https://<api-host>/v1/webhooks/paystack`
   - Bytid dashboard → Webhooks → `https://<api-host>/v1/webhooks/bytid` (add one endpoint per environment and copy its signing secret into `BYTID_WEBHOOK_SECRET`)

> Free-tier notes: Render's free web services sleep when idle and free databases
> expire after a period. Verify current terms before relying on them. If the
> worker is not on a free plan, scheduled splits and payout reconciliation only
> run while a worker is deployed.

## Option B – Docker Compose (any VM)

```bash
cp .env.example .env
docker compose up -d --build
```

Compose includes PostgreSQL, Mailpit, the API and the worker. Put a TLS reverse
proxy (Caddy/Nginx) in front of port 8080 in production.

## Option C – Bare binaries

```bash
go build -o bin/api ./cmd/api
go build -o bin/worker ./cmd/worker
DATABASE_URL=... JWT_SECRET=... ./bin/api
DATABASE_URL=... JWT_SECRET=... ./bin/worker
```

## Environment variables

See [`.env.example`](../.env.example) for the complete list. Required in every
environment:

| Variable | Notes |
|---|---|
| `DATABASE_URL` | `postgres://user:pass@host:5432/db?sslmode=require` |
| `JWT_SECRET` | ≥ 32 chars, `openssl rand -base64 48` |
| `REFRESH_TOKEN_PEPPER` | ≥ 16 chars in production |

Production validation rejects `EMAIL_PROVIDER=log`, missing SMTP/Resend
credentials and weak secrets. Provider credentials are optional: without them
the corresponding endpoints return explicit 503 errors.

## Migrations

Migrations are embedded in the binary and applied at API startup under a
PostgreSQL advisory lock. Rollback is a manual `goose down` operation using the
migration files; take a database backup first.

## Health checks

- `GET /healthz` – process liveness
- `GET /readyz` – PostgreSQL connectivity (use for load balancers)

## Demo recording

1. Start Compose and open Mailpit (http://localhost:8025).
2. Register via Postman; verify the email with the token from Mailpit.
3. Complete BVN KYC with a Bytid sandbox key (`uvk_test_…`, free from
   https://www.bytid.com/sign-up; sandbox record Adaeze Okafor, 1990-01-15),
   or grant a tier for a UI-only demo.
4. Add a beneficiary and fixed/percentage/savings rules.
5. Demonstrate webhook ingestion with the signed simulator (pass the user's
   dedicated account number so strict attribution fields are present):
   ```bash
   PAYSTACK_SECRET_KEY=$PAYSTACK_SECRET_KEY \
     ./scripts/simulate_paystack_webhook.sh ada@example.com 60000000 demo_salary_1 http://localhost:8080 <dedicated-account-number>
   ```
   This is a clearly-labelled test-mode simulation; it does not move money.
   Note: crediting additionally requires provider-side verification of the
   transaction — in a purely local demo the event is stored/flagged rather
   than credited. The credited path is demonstrated with the fake provider
   in the test suite (see `docs/DEMO_VIDEO_SCRIPT.md`).
6. Show the worker logs processing the event, then (in the test-harness
   segment) the split execution, savings balance, payout statuses and
   wallet statement.
7. Show `GET /v1/admin/ledger/reconciliation` returning `balanced: true`.
8. (Optional) Demonstrate a failed transfer by pointing
   `PAYSTACK_BASE_URL` at a stub, then retry the payout.

## Security checklist for production

- TLS terminated at the proxy; `CORS_ALLOWED_ORIGINS` restricted
- Secrets in the platform secret store, never in git
- Database backups and `sslmode=require`
- Webhook secrets configured on both sides (Paystack secret; Bytid `whsec_…` signing secret per environment)
- Rate limits tuned for expected traffic
- Admin users granted deliberately (`UPDATE users SET role='admin' ...`)
