# KYC provider migration: Dojah → Bytid

Date: 2026-12-05
Status: implemented and tested locally. **No real Bytid sandbox request has
been made** — Bytid credentials are intentionally left empty in `.env` until
they are obtained from the Bytid dashboard (see §7). Nothing was committed or
pushed.

## 1. Migration summary

PaySplit's KYC provider was replaced with Bytid
(<https://www.bytid.com/>, API reference <https://www.bytid.com/docs>) behind
a new provider-neutral `kyc.Provider` interface. The existing client-facing
routes and business rules are preserved:

- `POST /v1/kyc/nin`, `POST /v1/kyc/bvn`, `GET /v1/kyc/status` — unchanged
  request/response shapes (NIN additionally accepts optional
  `first_name`/`last_name`/`dob` for Bytid field matching).
- Additive routes: `POST /v1/kyc/nin/face-match`,
  `POST /v1/kyc/bvn/face-match`, `POST /v1/kyc/liveness/sessions`,
  `GET /v1/kyc/liveness/{id}`, `POST /v1/kyc/liveness/{id}/simulate`
  (sandbox only).
- Webhook route moved: `POST /v1/webhooks/dojah` →
  `POST /v1/webhooks/bytid`.
- State machine (`pending` → `verified`/`rejected`/`failed`), tier mapping
  (NIN→1, BVN→2, liveness after BVN→3), tier limits, payout blocking for
  tier 0, KYC notifications and audit logging are unchanged. A BVN face match
  driven by a passed liveness session now reaches tier 3 directly; a
  selfie-only face match does not (Bytid reports liveness `not_checked`).

Why Bytid replaced Dojah:

- One documented API for BVN lookup, NIN lookup, face match against the
  registry photo, and hosted liveness — the previous integration had no
  liveness session creation (webhook-only) and an unconfirmed webhook scheme.
- Free, deterministic sandbox: sandbox keys (`uvk_test_…`) never touch a real
  registry and cost nothing; the outcome is chosen by the last two digits of
  the test number (see §5), so every success/failure path is testable in CI.
- Documented webhook signing (`Bytid-Signature: t=…,v1=…`, five-minute replay
  window) and idempotency references (retrying a timed-out check with the
  same `reference` returns the original result instead of a second charge).

## 2. Official documentation references

- Product/sandbox/pricing: <https://www.bytid.com/>
- API reference (base URL, auth, endpoints, webhook format, sandbox rules):
  <https://www.bytid.com/docs>

Facts taken from the official reference (not invented):

| Item | Official value |
|---|---|
| Base URL | `https://api.bytid.com/v1` |
| Auth | `Authorization: Bearer uvk_test_…` (sandbox) / `uvk_live_…` (live) |
| BVN lookup / face match | `POST /identity/bvn`, `POST /identity/bvn/face-match` |
| NIN lookup / face match | `POST /identity/nin`, `POST /identity/nin/face-match` |
| Liveness | `POST /liveness/sessions`, `GET /liveness/sessions/{id}`, `POST /liveness/sessions/{id}/simulate` (sandbox only) |
| Status retrieval | `GET /verifications/{id}`, `GET /verifications?reference=…` |
| Hosted links | `POST /kyc/requests`, `GET /kyc/requests/{id}` |
| Envelope | `{success, data, request_id}`; errors `{success:false, error:{code,message,details}, request_id}` |
| Check statuses | `verified`, `not_found`, `failed` (decide on `data.status`, not HTTP code) |
| Face match | `matched`/`not_matched`/`unavailable`, `score`, `liveness: passed|not_checked` |
| Idempotency | client `reference` (≤100 chars); reuse → `409 duplicate_reference`, fetch original via `GET /verifications?reference=…` |
| Errors | `400 validation_error`, `401 invalid_api_key`, `402 insufficient_balance`, `403 insufficient_scope|ip_not_allowed|live_not_enabled|business_suspended`, `404 not_found`, `409 duplicate_reference`, `422 liveness_not_usable`, `429 rate_limited`, `500 internal_error`, `503 check_unavailable` |
| Webhook | `POST` signed JSON; headers `Bytid-Signature: t=<unix>,v1=<hex>`, `Bytid-Event`, `Bytid-Event-Id`; `v1` = HMAC-SHA256(signing secret `whsec_…`, `"<t>.<raw body>"`); reject >5 min; events include `verification.completed`, `liveness.completed`, `kyc.completed`, `webhook.test`; payload `{id,type,created_at,environment,data}` with no identity record; deduplicate on `id`; reply 2xx within 10s |
| Sandbox | free with a `uvk_test_` key; outcome by last two digits of `id_number` (see §5); simulated person ADAEZE TEST OKAFOR, born 1990-01-15 |
| Pricing note | sandbox calls free; live BVN/NIN lookup ₦100, with face match ₦150, liveness session ₦50 (per official pricing page) |

## 3. Files created

- `internal/kyc/bytid.go` — Bytid client + `Provider` interface.
- `internal/kyc/bytid_test.go` — client/outcome/webhook unit tests against a
  fake implementing the documented Bytid envelope and sandbox rules.
- `migrations/00003_kyc_provider_bytid.sql` — forward migration (§6).
- `docs/KYC_PROVIDER_MIGRATION.md` — this report.
- `docs/ASSESSMENT_TRACEABILITY.md` — assessment-requirement traceability.

## 4. Files modified / removed

Modified:

- `.env`, `.env.example` — Dojah block replaced with Bytid block (§7). All
  other variables (Supabase `DATABASE_URL`, JWT, refresh pepper, Paystack,
  email, tier policy) untouched. `.env` is gitignored and mode `0600`.
- `internal/config/config.go` — `KYCProvider` (default `bytid`, validated),
  `BytidAPIKey`/`BytidBaseURL`/`BytidWebhookSecret`, key-prefix validation
  (`uvk_test_`/`uvk_live_`).
- `internal/app/app.go` — wires `NewBytidClient` and `cfg.BytidWebhookSecret`.
- `internal/kyc/models.go` — `ProviderBytid`, provider-outcome fields,
  `ErrInvalidLiveness`.
- `internal/kyc/service.go` — provider interface, outcome mapping, face-match
  submissions, liveness sessions, Bytid webhook handling/dedupe.
- `internal/kyc/handler.go` — additive face-match/liveness routes; webhook at
  `/bytid` reading `Bytid-Signature`.
- `internal/kyc/repository.go` — provider-parameterised lookup, new columns,
  pending-only `Finalize`, Bytid webhook-event dedupe records.
- `tests/harness_test.go`, `tests/api_test.go` — fake Bytid server, KYC and
  face-match integration tests.
- `docs/openapi.yaml`, `postman/PaySplit.postman_collection.json`,
  `README.md`, `docs/tool-choices.md`, `docs/DEPLOYMENT.md`,
  `docs/PROGRESS.md`, `docs/FINAL_AUDIT.md`, `render.yaml`.

Removed:

- `internal/kyc/dojah.go` (client), the `/v1/webhooks/dojah` route, all
  `DOJAH_*` configuration, and Dojah references from active code/docs. No Go
  module dependencies were removed (none were Dojah-specific) and
  `migrations/00001_core_schema.sql` was **not** edited: historical
  `provider='dojah'` rows remain valid history.

## 5. Bytid environment variables required

```dotenv
KYC_PROVIDER=bytid
BYTID_API_KEY=
BYTID_BASE_URL=https://api.bytid.com/v1
BYTID_WEBHOOK_SECRET=
```

`BYTID_API_KEY` is a single bearer key per the official docs (the key itself
selects sandbox vs live). `BYTID_WEBHOOK_SECRET` is the `whsec_…` signing
secret of the webhook endpoint registered in the Bytid dashboard. With the
key empty, KYC endpoints return `503 kyc_not_configured` — never a fabricated
success.

## 6. Database migrations introduced

`migrations/00003_kyc_provider_bytid.sql` (goose, forward-only; Down reverses
only the schema changes):

- `kyc_verifications.provider` default `'dojah'` → `'bytid'` (existing rows
  keep their provider values).
- New nullable provider-neutral columns: `provider_verification_id`
  (Bytid verification/liveness-session id), `face_match_status`
  (`matched|not_matched|unavailable`), `liveness_status`
  (`pending|passed|failed|expired|not_checked`).

No tables or columns are dropped, no data is deleted or rewritten, and
migration `00001`/`00002` are untouched. The suite's fresh-database and
rollback/reapply tests cover this migration.

## 7. Obtaining sandbox credentials (steps for the owner)

1. Sign up at <https://www.bytid.com/sign-up> — a sandbox key (`uvk_test_…`)
   is available immediately and free.
2. Put it in `.env` as `BYTID_API_KEY=uvk_test_…` (never commit `.env`).
3. In the Bytid dashboard under **Webhooks**, add a sandbox endpoint
   `https://<your-api-host>/v1/webhooks/bytid`, then copy that endpoint's
   signing secret (`whsec_…`) into `BYTID_WEBHOOK_SECRET`. Locally, use a
   tunnel (e.g. ngrok) for the public HTTPS URL, or skip webhooks locally and
   poll `GET /v1/kyc/liveness/{id}`.
4. Restart the API. No code change is needed to go live later: swap in a
   `uvk_live_…` key (after completing Bytid's live-enablement/KYC steps) and
   a live webhook endpoint secret.

## 8. Verified sandbox capabilities (from official docs + local fake)

Local tests use a fake that implements the documented envelope and sandbox
rules; they prove PaySplit's client/mapping behaviour, not Bytid's servers.

- BVN verification (`POST /identity/bvn`) with field matches.
- NIN verification (`POST /identity/nin`).
- Face match with `selfie_image` (liveness `not_checked`) and with
  `liveness_session_id` (liveness `passed`); `not_matched` on suffix `98`.
- Liveness session create/get/simulate (sandbox-only simulate refuses live
  keys).
- Status retrieval (`GET /verifications/{id}`, by reference) including
  `409 duplicate_reference` recovery.
- Webhook HMAC verification, 5-minute replay rejection, event-id dedupe.
- Sandbox outcomes by suffix: `00`→`not_found` (rejected/422), `99`→`failed`
  (fail-closed 502), `98`→face `not_matched` (rejected), else verified
  against ADAEZE TEST OKAFOR / 1990-01-15.
- Tier enforcement: plain NIN→1, BVN→2, BVN+liveness→3, selfie-only→2,
  liveness alone never grants tier 3; tier 0 cannot disburse (existing suite).

## 9. Unverified capabilities / remaining blockers

- **Real Bytid sandbox calls: NOT VERIFIED.** No `uvk_test_…` key was
  available in this environment, so no authenticated request was sent to
  `https://api.bytid.com/v1`. This blocks claiming live sandbox success.
- **Live camera liveness and webhook delivery to a public URL: NOT VERIFIED**
  (requires deployment + dashboard endpoint registration).
- **Hosted verification links** (`POST /kyc/requests`): client methods are
  implemented and unit-tested (`CreateVerificationLink`/`GetVerificationLink`)
  but no PaySplit endpoint exposes them; the PaySplit flow uses liveness
  sessions + face match instead.
- **Selfie upload size:** the documented provider limit is 8MB of image, but
  PaySplit's global request-body limit is 1MB, so large base64 selfies are
  rejected at the edge. Use a liveness session (recommended) for real
  clients. This is a known limitation, not a silent failure.
- Live-mode pricing/billing behaviour and any account-specific key scopes/IP
  allowlists are dashboard-side and unverified.

## 10. Actual test results (2026-12-05, this environment)

```
go fmt ./...          PASS (no unformatted files afterwards)
go vet ./...          PASS
go build ./...        PASS
go test ./...         PASS (all packages; tests: ok 37.6s)
go test -race ./...   PASS (all packages; tests: ok 89.9s)
```

KYC-specific coverage added/updated:

- `internal/kyc/bytid_test.go`: bearer auth header, invalid credentials
  (401), BVN/NIN verified, sandbox `00`/`99` outcomes, field mismatch,
  selfie and liveness-session face match, `liveness_not_usable`, sandbox-only
  simulate guard, duplicate-reference recovery, provider timeout, verification
  links client, `mapOutcome` table, tier mapping, webhook signature
  valid/tampered/wrong-secret/expired/future/malformed.
- `tests/` integration: BVN→tier 2 with no raw-BVN leakage, short-NIN 422,
  sandbox `00`→422, `…99`→502 fail-closed, liveness session creation +
  signed `liveness.completed` webhook→tier 3, duplicate webhook counted once,
  bad/expired signatures→401, face-match route validation, selfie-only→tier 2,
  BVN+liveness face-match→tier 3, OpenAPI↔router match, payout blocking for
  unverified users (existing tests).

## 11. Testing KYC end to end (with a real sandbox key)

1. Set `BYTID_API_KEY=uvk_test_…` (and optionally `BYTID_WEBHOOK_SECRET`)
   in `.env`; start the API (`go run ./cmd/api` or Compose).
2. Register/login, then verify a BVN (sandbox record):
   `POST /v1/kyc/bvn {"bvn":"12345678901","first_name":"Adaeze","last_name":"Okafor","dob":"1990-01-15"}`
   → tier 2. Change the BVN suffix to `00` for a rejection and `99` for a
   fail-closed provider outage.
3. Liveness: `POST /v1/kyc/liveness/sessions {}` → open the returned `url`
   in a phone browser and complete the check, or (sandbox only)
   `POST /v1/kyc/liveness/{verification_id}/simulate {"outcome":"passed"}`.
   Then `GET /v1/kyc/liveness/{verification_id}` or check
   `GET /v1/kyc/status` → tier 3. With a public webhook URL registered, the
   signed `liveness.completed` event finalizes the session without polling.
4. Face match: `POST /v1/kyc/bvn/face-match` with the passed
   `liveness_session_id` → tier 3 in one check.
5. Confirm no raw NIN/BVN or selfie data appears in responses, logs, or the
   database (`kyc_verifications` stores only `****last4` plus outcome fields).

## 12. Requirement classification

| Requirement | Class | Evidence |
|---|---|---|
| Inspect existing Dojah implementation & KYC effects | PASS | §4 inventory; tier/notification/payout code preserved |
| Review official Bytid docs; confirm free sandbox | PASS | §2 (bytid.com/docs fetched 2026-12-05) |
| Remove Dojah client/config/env/webhook/tests/docs | PASS | §4; grep for `dojah` clean outside historical migration 00001, this report's history notes, and migration comments |
| Bytid BVN verification | PASS (local) / NOT VERIFIED (live) | client + fake tests §8/§10 |
| Bytid NIN verification | PASS (local) / NOT VERIFIED (live) | client + fake tests |
| Facial liveness | PASS (local) / NOT VERIFIED (live camera) | sessions + simulate guard + webhook/polling |
| Facial identity matching | PASS (local) | selfie + liveness-session face match tests |
| Verification session creation | PASS | liveness sessions; verification links PARTIAL (client only, §9) |
| Verification status retrieval | PASS | polling endpoint + `GET /verifications` client |
| Async callbacks + webhook signature verification | PASS (local) | HMAC `t=…,v1=…`, 5-min window, dedupe (§10) |
| Provider errors / timeouts / safe retries | PASS | bounded retries reusing `reference`, 409 recovery, generic transport errors |
| Duplicate event protection | PASS | `webhook_events` unique event ids + pending-only finalize + terminal guards |
| Env configuration (.env/.env.example/config/wiring) | PASS | §5; unrelated secrets preserved; credentials left empty |
| Preserve KYC state machine/tiers/limits/notifications | PASS | full suite incl. payout-blocking tests |
| Database compatibility | PASS | migration 00003; no data loss; rollback test |
| Preserve unrelated features | PASS | full test suite + race PASS |
| Security (auth, constant-time compare, replay, idempotency, no identity logging/storage, fail-closed) | PASS with PARTIAL note | selfie size limited by global 1MB body limit (§9); photos never requested/stored |
| Update API docs (OpenAPI/Postman/README/tool-choices/FINAL_AUDIT/deployment/env) | PASS | router-match test; Postman JSON valid |
| Automated tests for listed cases | PASS | §10 (unit + integration) |
| Real sandbox verification succeeded | BLOCKED | needs owner's free `uvk_test_…` key (§7/§9) |
| Talent Nation compliance (real provider, NIN/BVN, liveness, free sandbox, no fabricated responses, disbursement restrictions, tiers, auditable records) | PARTIAL | all implemented and locally tested; live-sandbox proof pending owner's key |

## 13. Final status

Migration code, configuration, database compatibility, documentation and
tests are complete and passing locally. The single remaining step is the
owner's: obtain a free Bytid sandbox key, set the four `BYTID_*`/
`KYC_PROVIDER` variables, and run §11. Until an authenticated sandbox request
succeeds, live Bytid verification must be reported as **NOT VERIFIED**, not
as passed. No commit or push was made.

## Remediation update — 2026-12-06 (identity ownership)

Supersedes the tier outcomes described above (historical record kept):

- The authoritative identity returned by Bytid is now compared against the
  registered profile (first/last name, DOB where available) in
  `applyIdentity` for BOTH the synchronous and webhook paths; mismatches
  and missing authoritative demographics are rejected fail-closed.
- Plain BVN/NIN demographic matches ceiling at **tier 1** (previously
  BVN→2). Tier 2+ requires face-match ownership evidence; tier 3 requires
  BVN face match driven by a passed liveness session. Selfie-only → tier 1.
- BVN/NIN are bound per account by keyed HMAC fingerprints
  (`KYC_IDENTITY_HMAC_KEY`, migration 00010) with database uniqueness for
  verified identities; historical masked-only rows are unbound and require
  re-verification. Renaming a verified profile resets KYC to tier 0.
- See docs/KYC_IDENTITY_OWNERSHIP_AUDIT.md,
  docs/KYC_IDENTITY_OWNERSHIP_REMEDIATION.md and
  docs/KYC_SECURITY_ARCHITECTURE.md. The §11 step-2 expectation "+tier 2"
  is superseded by tier 1 under the new policy.
