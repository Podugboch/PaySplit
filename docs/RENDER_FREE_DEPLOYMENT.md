# Render Free-Tier Deployment — Exact Instructions (Stage D)

Zero-cost assessment deployment: **one Render free web service** running
both the API and the worker under the supervisor binary, against an
**existing Supabase** project with an isolated assessment database.
No paid Render service, no Render database, no code changes required
to the API/worker themselves.

> Status of this document: configuration + instructions only. Nothing
> here has been deployed yet. Steps marked **(manual)** must be done by
> the account owner in the Render/Supabase/provider dashboards.

## 0. Architecture decision: API + worker in one container

`cmd/supervisor` runs `/app/api` and `/app/worker` as supervised
children of one container (Render `dockerCommand: /app/supervisor`):

- **Signal safety:** SIGTERM/SIGINT is forwarded to both children —
  the API drains HTTP (10s default shutdown), the worker drains jobs
  (30s drain, lease-safe completion writes). Grace: 45s, then SIGKILL.
- **Fail-fast:** if either child dies unexpectedly, the supervisor
  terminates the other and exits non-zero, so Render restarts the
  whole unit rather than silently running half a deployment.
- **Durability does not depend on uptime:** jobs, leases, fencing
  tokens, webhook events, and reconciliation cursors all live in
  PostgreSQL. A restart/spin-down loses nothing: expired leases are
  reclaimed, stale webhooks requeued, missed deposits rediscovered by
  the reconciliation loop on wake.
- **Free-tier sleep:** Render free web services spin down after
  inactivity and wake on the next HTTP request (~1 min cold start).
  While asleep the worker does not run — scheduled distributions and
  payout jobs simply wait in the durable queue and execute on wake.
  Financial safety is preserved (no job is lost or double-run;
  `SKIP LOCKED` claims + fencing), but timing is best-effort. This is
  acceptable for assessment; it is not a production SLO.
- **No unsupervised process:** the supervisor is PID 1; there is no
  detached/background daemon and nothing is silently disabled. If
  combined hosting ever becomes unacceptable, split back to the
  two-service blueprint in git history (`render.yaml` pre-Stage-D) —
  the binaries are unchanged.

## 1. Supabase: isolated assessment database **(manual)**

1. In the Supabase dashboard, either create a **new free project** for
   the assessment (preferred — clean isolation) or, in the existing
   project, create a separate database (SQL editor:
   `CREATE DATABASE paysplit_assessment;` — if your plan/roles deny
   this, use a new project instead; do not reuse the dev database).
2. Set/confirm the database password (Project Settings → Database →
   Reset database password if unknown). Keep it secret.
3. Copy the **Session pooler** connection string (Dashboard → Connect →
   Session pooler, port **5432**). Do **not** use the transaction
   pooler (6543): PaySplit uses `pgx` prepared statements and a
   session-level advisory lock for migrations, both of which require
   a pinned session. Do **not** use the direct `db.<ref>.supabase.co`
   string: free projects are IPv6-only there and Render egress is
   IPv4.
4. Form the final URL exactly as the dashboard shows, pointing at the
   assessment database, and append `?sslmode=require`, e.g.:
   `postgres://postgres.<PROJECT_REF>:<DB_PASSWORD>@aws-0-<REGION>.pooler.supabase.com:5432/<DB_NAME>?sslmode=require`
   (copy the dashboard's host/user format verbatim; only the database
   segment and password are yours to adjust).
5. This value goes only into Render's `DATABASE_URL` (step 3). Never
   commit it.

## 2. Provider sandbox credentials **(manual)**

Use **sandbox/test credentials only**, freshly issued for this
deployment (rotate any sandbox key that was ever shared in chat,
issues, shell history, or screenshots — the dev `.env` keys must be
treated as exposed-by-association and reissued):

- Paystack **test** secret key + webhook secret (dashboard → API Keys & Webhooks → test mode)
- Bytid sandbox key (`uvk_test_…`) + webhook signing secret
- Monnify **sandbox** keys/contract (if second-provider reads are wanted;
  disbursements stay pending Monnify approval regardless)
- Brevo API key (`xkeysib-…`, step 5)

## 3. Render service creation **(manual)**

1. Render Dashboard → **New +** → **Blueprint** → connect
   `Podugboch/PaySplit`, branch **`main`** (after the Stage D
   correction PRs are merged). Render reads `render.yaml` from the
   repo root and provisions the single free web service
   `paysplit-api` (Docker, oregon). If the blueprint prompt asks for
   `sync: false` values, enter them per §4 — or leave blank and set
   them under the service's **Environment** tab before first deploy.
2. Alternatively (no blueprint): **New + → Web Service** → same repo,
   branch `main`, runtime **Docker**, Dockerfile `./Dockerfile`,
   start command `/app/supervisor`, plan **Free**, region oregon,
   health check path `/readyz`. (Blueprint is preferred — it encodes
   exactly this.)
3. Verify Settings → **Port** shows `10000` (free default). The app
   binds `HTTP_ADDR` (blueprint sets `:10000`); if the dashboard port
   differs, change `HTTP_ADDR` to match `: <assigned-port>`.
4. Deploy. First boot applies migrations (see §6) — watch logs (§8).

No paid service is required at any point: web=free, no database
resource, no worker service.

## 4. Environment variables (exact names; values per category)

| Variable | Source | Notes |
|---|---|---|
| `APP_ENV` | `production` | blueprint value |
| `APP_NAME` | `PaySplit` | blueprint value |
| `DATABASE_URL` | Supabase session-pooler URI (§1) | secret |
| `BASE_URL` | `https://<your-service>.onrender.com` | **required manual** — blueprint prompts; must be https or production boot fails validation. Set to the exact public origin after first deploy if the generated host differs |
| `HTTP_ADDR` | `:10000` | blueprint value; adjust to assigned Port if needed |
| `AUTO_MIGRATE` | `true` | web applies migrations at boot |
| `JWT_SECRET` | Render-generated | fresh for this deployment; ≥32 chars enforced |
| `REFRESH_TOKEN_PEPPER` | Render-generated | fresh; ≥16 chars enforced |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `paysplit` / `paysplit-api` | blueprint values |
| `KYC_IDENTITY_HMAC_KEY` | generated **or existing** | fresh DB → generated is correct. **Reusing a DB whose fingerprints were minted with dev keys → set the EXISTING key material instead** (same for the pair below) |
| `SALARY_SENDER_HMAC_KEY` | generated **or existing** | as above |
| `SALARY_SENDER_HMAC_KEY_VERSION` | `v1` | bump only on rotation (with `…_PREVIOUS_KEYS` retaining old material) |
| `AUTO_DISTRIBUTION_SUSPENDED` | `true` initially | lift to `false` only after §7 validation |
| `ROUTING_AUTO_FAILOVER_ENABLED` | `false` | never enable for assessment |
| `MONNIFY_MFA_ENABLED` | `true` | never submit OTPs; keep enabled |
| `MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS` | `false` | startup rejects `true` in production (even in sandbox assessment) |
| `SANDBOX_ASSESSMENT` | `true` | explicit opt-in: allows sandbox provider endpoints/credentials on production HTTPS; live keys/endpoints are rejected while set. All other production controls still apply |
| `PAYSTACK_SECRET_KEY`, `PAYSTACK_WEBHOOK_SECRET` | Paystack **test** keys (manual) | webhook secret may fall back to the API secret if unset |
| `KYC_PROVIDER` | `bytid` | only accepted value |
| `BYTID_API_KEY`, `BYTID_WEBHOOK_SECRET` | Bytid sandbox (manual) | key must start `uvk_test_` |
| `BYTID_BASE_URL` | `https://api.bytid.com/v1` | blueprint value |
| `MONNIFY_API_KEY`, `MONNIFY_SECRET_KEY`, `MONNIFY_CONTRACT_CODE`, `MONNIFY_SOURCE_ACCOUNT_NUMBER` | Monnify sandbox (manual; optional — leave unset to keep Monnify unregistered) | |
| `MONNIFY_BASE_URL` | `https://sandbox.monnify.com` | blueprint value |
| `EMAIL_PROVIDER` | `brevo` | see §5 (SMTP is blocked on free tier; Brevo uses HTTPS API) |
| `BREVO_API_KEY` | Brevo API key `xkeysib-…` (manual) | required when `EMAIL_PROVIDER=brevo`; do not enter it as `RESEND_API_KEY` |
| `EMAIL_FROM` | verified Brevo sender, e.g. `PaySplit <no-reply@<your-verified-domain>>` (manual) | must be a sender/domain verified in Brevo, else sends are rejected |
| `OPS_ALERT_WEBHOOK_URL` | optional alert receiver | manual/blank |
| `CORS_ALLOWED_ORIGINS` | exact browser origin(s), e.g. `https://<your-service>.onrender.com` | manual; no wildcard |

All other settings use code defaults (`.env.example` documents them);
production validation fails fast on weak/short secrets, non-https
`BASE_URL`, `log` email, or short HMAC keys.

**HMAC key rule:** generated-fresh keys are correct *only* for a fresh
assessment database. If the assessment DB is ever seeded/restored from
data whose fingerprints were minted under the dev keys, first copy the
dev key material into these variables (and any prior versions into
`SALARY_SENDER_HMAC_PREVIOUS_KEYS` / `KYC_IDENTITY_HMAC_PREVIOUS_KEYS`)
*before* enabling financial operations, or those fingerprints become
unverifiable (deposits fail closed to awaiting-confirmation — safe,
but sources stop matching).

## 5. Email (free-tier route)

Render's free tier blocks outbound SMTP (ports 25/465/587), so no SMTP
sender (including Brevo relay) can work here. Use the **Brevo HTTPS API**
sender (`EMAIL_PROVIDER=brevo`, `BREVO_API_KEY=xkeysib-…`): in Brevo,
verify your sending domain/sender, create an API key (Settings → SMTP &
API → API Keys), and set `EMAIL_FROM` to that verified sender
(`PaySplit <no-reply@<verified-domain>>`). Do **not** paste the Brevo
key into `RESEND_API_KEY` — that variable is only read by the Resend
sender, which calls `api.resend.com` and would reject a Brevo key.
**Delivery is not verified by this deployment procedure** — send one
test verification email after deploy and confirm receipt before
relying on it (blocker B8 remains open until then). Optionally, after
that smoke test passes, set `EMAIL_VERIFICATION_REQUIRED=true` so
unverified users cannot log in; leave it `false` (default) until then.

## 6. Migrations & B17 detector (before enabling financial ops)

1. First boot with `AUTO_MIGRATE=true` applies goose migrations
   **00001–00016** under an advisory lock. Confirm in logs:
   `database migrations applied`. Verify in Supabase SQL editor:
   `SELECT version_id, is_applied FROM goose_db_version ORDER BY id;`
   — highest applied `version_id` must be **16**.
2. B17 duplicate detector (read-only SQL; run in Supabase SQL editor
   against the assessment DB):

   ```sql
   SELECT a.user_id, a.provider, a.id AS source_a, b.id AS source_b
   FROM payroll_sources a
   JOIN payroll_sources b
     ON b.user_id = a.user_id AND b.provider = a.provider AND b.id > a.id
   WHERE a.is_active AND b.is_active
     AND (a.sender_fingerprints && b.sender_fingerprints
          OR a.sender_fingerprint = b.sender_fingerprint);
   ```

   Expect **0 rows** on a fresh assessment DB. If rows appear:
   deactivate the superseded (older `id` is not authoritative — keep
   the newest per pair) via the owner API (`DELETE
   /v1/payroll-sources/{id}`) — never delete/merge/reassign rows.
   Do not enable distributions until this is clean.
3. Keep `AUTO_DISTRIBUTION_SUSPENDED=true` through §7.

## 7. Initial startup & public verification **(manual checks)**

1. Render → service → **Logs**: expect migration line, then API
   `api_listening` and worker `worker_started` under the supervisor.
2. Public probes: `curl https://<service>/healthz` → `{"status":"ok"}`;
   `curl https://<service>/readyz` → `{"status":"ready"}` (DB-backed).
3. Smoke (sandbox only): register a test user → check Brevo delivery
   of the verification email → login → `GET /v1/kyc/status`.
4. Provider webhooks (when ready): point Paystack test webhook to
   `https://<service>/v1/webhooks/paystack`, Bytid to
   `…/v1/webhooks/bytid` (Monnify sandbox deliveries are unsigned —
   leave acceptance disabled; deposits still reconcile via listing).
5. Lift the hold only after 2–4 pass: `AUTO_DISTRIBUTION_SUSPENDED=false`
   (dashboard redeploy) and/or the durable admin control
   (`PUT /v1/admin/salary-identification/suspension`).
6. Sleep behaviour: leave the service idle ~15+ min, then hit
   `/healthz` — expect a slow first response (wake), then normal
   service; worker loops resume (logs should show job/scheduler
   activity without errors).

## 8. Rollback

Redeploy the previous commit from the Render dashboard (service →
Manual Deploy → choose commit), or suspend the service. Code rollback
does not touch the database; migrations are additive (00016's Down
drops only its own columns/indexes — run it only deliberately).

## 9. Manual-actions checklist (owner only)

- [ ] Supabase: create isolated assessment DB/project; copy session-pooler URI
- [ ] Rotate/reissue sandbox credentials (Paystack, Bytid, Monnify, Brevo)
- [ ] Render: create blueprint service (free) from `main`; supply all `sync: false` env values
- [ ] Set `BASE_URL` to the exact `*.onrender.com` origin; confirm `HTTP_ADDR` matches assigned Port
- [ ] Confirm HMAC strategy: fresh-generated (fresh DB) vs copied existing keys (reused DB)
- [ ] First deploy; verify migration to version 16 (logs + SQL)
- [ ] Run B17 detector SQL → 0 rows (or deactivate superseded)
- [ ] Smoke test §7 (health/ready, register→Brevo email→login)
- [ ] Configure provider webhook URLs; only then lift `AUTO_DISTRIBUTION_SUSPENDED`
