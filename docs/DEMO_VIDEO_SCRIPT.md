# Demonstration Video Script (3–5 minutes)

Date: 2026-12-07. **Recording status: PENDING** (script ready; no video
recorded, no live provider transaction made or implied). Every segment
is labeled on-screen as **LOCAL** (real PaySplit stack, disposable DB),
**MOCK** (in-process fake providers inside Go tests), **SANDBOX**
(recorded real-provider sandbox evidence), or **BLOCKED** (external
gate — narrated, never faked).

Runtime target: **4m30s–5m00s**. Narration is in quotes; commands are
exact. Expected outputs are shapes/values from the verified runs —
re-run each command once before recording and keep the retake, not this
page, if output differs.

## Pre-recording checklist (off-camera)

```sh
docker compose up -d postgres mailpit     # local DB + mail UI
cp .env.example .env                      # fill secrets; EMAIL_PROVIDER=log locally
go build ./...                            # warm cache so tests start fast
export BASE="http://localhost:8080" EMAIL="ada@example.com" PASSWORD="<your-demo-password>"
```

## 0:00–0:25 — Title & honesty frame (LOCAL)

On screen: `README.md` title + architecture diagram 1.

> "PaySplit routes a salary into savings and beneficiary payouts under
> user rules, on a double-entry ledger. This demo runs the real API and
> worker locally. Segments using fake providers are labeled MOCK on
> screen; anything needing provider approval is labeled BLOCKED — I
> won't fake a live transaction."

## 0:25–0:50 — Stack up (LOCAL)

```sh
docker compose up -d --build api worker
curl -s http://localhost:8080/healthz     # {"status":"ok"}
curl -s http://localhost:8080/readyz      # {"status":"ready"}
```

> "Compose starts PostgreSQL, Mailpit, the API, and the worker.
> Migrations 00001 through 00015 applied automatically. Readiness is
> database-backed."

## 0:50–1:25 — Authentication (LOCAL, Mailpit)

```sh
curl -s -X POST "$BASE/v1/auth/register" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\",\"first_name\":\"Ada\",\"last_name\":\"Okafor\"}"
# open http://localhost:8025 — verification mail arrived in Mailpit
TOKEN=$(curl -s http://localhost:8025/api/v1/messages | jq -r '.messages[0].text' | grep -oE '[A-Za-z0-9_-]{20,}' | head -1)
curl -s -X POST "$BASE/v1/auth/verify-email" -H 'Content-Type: application/json' -d "{\"token\":\"$TOKEN\"}"
curl -s -X POST "$BASE/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" | tee /tmp/login.json
export ACCESS=$(jq -r .data.access_token /tmp/login.json)
export REFRESH=$(jq -r .data.refresh_token /tmp/login.json)
curl -s "$BASE/v1/users/me" -H "Authorization: Bearer $ACCESS"
```

Expected: register `201` with `kyc_tier: 0`; verify-email `200`; login
returns `access_token` + `refresh_token`; `/users/me` echoes Ada.

> "Passwords are bcrypt-hashed; access is a short-lived JWT and the
> refresh token rotates on every use — replaying a spent one is
> rejected. Role and KYC tier are re-read from the database on every
> request, so stale tokens can't keep revoked privilege."

## 1:25–2:00 — KYC tiers (MOCK segment + SANDBOX evidence)

On screen: Diagram 2 (auth+KYC workflow). Terminal:

```sh
go test ./tests/ -run 'TestKYCFlowAndWebhook|TestKYCBytidFaceMatch' -count=1 -v 2>&1 | grep -E '^(=== RUN|--- )'
```

Expected: both tests `PASS` (fake Bytid deterministic outcomes).

> "KYC runs against Bytid. Demographics alone — the authoritative
> record must match the profile — award Tier 1 only, which cannot move
> money. A passed, owner-bound, single-use liveness session plus face
> match reaches Tier 3 via BVN. This segment executes against the fake
> Bytid; the same journey was run against Bytid's real sandbox —
> mismatch, replay, failed liveness, and expiry were each rejected
> there, and the correct path reached Tier 3. In a production
> deployment there is no simulate endpoint — it's guarded to
> sandbox/test environments."

(BLOCKED note if asked: a *live-recorded* Bytid segment needs the
owner's sandbox key on camera — not assumed here.)

## 2:00–2:35 — Wallets, beneficiaries, split rules (LOCAL read + MOCK write)

```sh
curl -s "$BASE/v1/wallets" -H "Authorization: Bearer $ACCESS"
# tier-0 demo user creating a beneficiary is fail-closed without provider config:
curl -s -X POST "$BASE/v1/beneficiaries" -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Mother","bank_code":"058","bank_name":"Test Bank","account_number":"0123456789"}'
go test ./tests/ -run 'TestBeneficiaryLifecycleAndOwnership|TestSplitExecutionEndToEnd' -count=1 -v 2>&1 | grep -E '^(=== RUN|--- )'
```

Expected: wallets list shows collection + savings (balances 0);
beneficiary create on the key-less local stack fails closed (provider
not configured / tier gate — *never* a fake success); both named tests
`PASS` (fake Paystack resolves accounts, records mappings; fixed +
percentage + savings rules execute conserving kobo).

> "Wallets are created at registration and backed by the ledger.
> Beneficiary creation validates the account through the provider and
> records a per-provider bank mapping; duplicates return 409 — under
> 20-way concurrency exactly one create won in load testing. Split
> rules are fixed kobo, basis-point percentages, or savings; preview
> dry-runs them, execute distributes, remainder stays put."

## 2:35–3:15 — Salary collection & distribution (MOCK credit path + LOCAL ingestion)

```sh
# LOCAL ingestion demo (signed simulation; strict attribution needs the
# receiver account + provider-side verification to CREDIT — see narration):
PAYSTACK_SECRET_KEY="$PAYSTACK_SECRET_KEY" ./scripts/simulate_paystack_webhook.sh \
  "$EMAIL" 60000000 demo_salary_1 http://localhost:8080 "<dedicated-account-number>"
# MOCK credit path (fake provider seeds verification; duplicate-safe):
go test ./tests/ -run 'TestDuplicateSalaryWebhook|TestConcurrentDepositProcessing' -count=1 -v 2>&1 | grep -E '^(=== RUN|--- )'
# MOCK salary-identification gate (friend's transfer held, employer-confirmed distributes once):
go test ./tests/ -run 'TestSalaryIdGate_FriendThenEmployerLifecycle' -count=1 -v 2>&1 | grep -E '^(=== RUN|--- )'
```

Expected: simulator prints `POST …/v1/webhooks/paystack (reference=demo_salary_1, amount=60000000 kobo)`;
locally the event is ingested/flagged rather than credited (no seeded
provider transaction to verify against); all tests `PASS` — duplicate
webhook delivery and concurrent processing credit **exactly once**, and
the friend-transfer scenario never auto-distributes.

> "Salary arrives at the dedicated account — PaySplit never debits a
> user's bank. Webhooks are signature-verified, stored, deduplicated,
> then verified with the provider and attributed to the dedicated
> account before crediting. A credited deposit is held until the owner
> confirms it as salary: Paystack and Monnify don't give authenticated
> payroll-purpose evidence, so this is owner-authorized routing, not
> autonomous identification. The gate test shows a friend's misleading
> 'Salary' transfer moving nothing, while the explicitly confirmed
> employer salary distributes exactly once. The simulator shows
> ingestion honestly: a purely local simulation is flagged, not
> credited, because crediting requires a verifiable provider
> transaction. Inside the harness — labeled MOCK here — duplicates
> credit once."

## 3:15–3:45 — Ledger integrity & admin visibility (LOCAL, disposable DB)

```sh
docker compose exec postgres psql -U paysplit -d paysplit \
  -c "UPDATE users SET role='admin' WHERE email='$EMAIL';"   # disposable demo DB only
curl -s "$BASE/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" | jq .data.access_token
export ACCESS="<paste new admin access token>"
curl -s "$BASE/v1/admin/ledger/reconciliation" -H "Authorization: Bearer $ACCESS"
curl -s "$BASE/v1/admin/health" -H "Authorization: Bearer $ACCESS" | jq '{database, queue, providers}'
```

Expected: reconciliation `200` with `"balanced": true` in `data`
(409 would mean drift); health shows database/queue/provider sections.

> "Every movement is a balanced double-entry posting of integer kobo;
> reconciliation proves debits equal credits. The admin health snapshot
> covers queue depth, breakers, intents, and alerts. This role grant is
> on the disposable demo database only."

## 3:45–4:20 — Provider resilience & failover safety (MOCK + BLOCKED)

```sh
go test ./tests/ -run 'TestF3|TestRoutingConcurrentWorkersSubmitOnce' -count=1 -v 2>&1 | grep -E '^(=== RUN|--- )'
```

Expected: F3 suites `PASS` — envelope failures ambiguous (no failover),
Monnify `PENDING_AUTHORIZATION` stays processing, reversed never fails
over, contradictory evidence blocks resubmission; concurrent workers
submit once. (Narration over the run; trim test output to PASS lines.)

> "Paystack is primary, Monnify secondary. Automatic failover fires
> only on a proven pre-submission rejection — ambiguous, MFA-pending,
> processing, reversed, or contradictory outcomes never resubmit.
> Failover is disabled by default. BLOCKED on screen: live Monnify
> disbursement and MFA acceptance await Monnify approval, and the
> simulator deposit is blocked by an HTTP 403 from Monnify's simulator
> — so no live cross-provider failover is claimed in this demo."

## 4:20–4:50 — Testing evidence (LOCAL commands, recorded long runs)

```sh
go test ./tests/ -run TestPhase8Security -count=1 -v 2>&1 | tail -12
# full suite (narrate recorded result; don't burn 2 minutes on camera):
# go test ./... -count=1   -> PASS, all packages (Phase 8/9 baseline)
```

Expected: 6 security tests `PASS` (BOLA 404, mass-assignment rejected,
SQLi spot-checks, SSRF redirect, CORS, no credential leakage).

> "The suite is 305 test functions against embedded PostgreSQL and fake
> providers: full pass, race-clean subsets, and real-process crash
> tests — worker, API, and database SIGKILL-and-restart all recover
> with exactly-once settlement. govulncheck is clean; gitleaks finds
> nothing in the repository tree."

## 4:50–5:00 — Close & blockers (BLOCKED slide)

> "Ready for sandbox assessment. Still externally gated, and labeled
> as such in the submission: Monnify disbursement approval and the
> simulator deposit, live webhook delivery without a public URL, Brevo
> email delivery, and a real `pg_dump` restore drill. Two prepublication
> release blockers remain: a patched Go toolchain and cross-version
> payroll-source uniqueness. V1 and V2 are closed at the engineering
> level with owner approval. Phase 5 and 6 acceptance remain pending on
> exactly those external items. Thank you."

## Recording notes

- Never show a real `.env`, token, BVN/NIN, or account number; demo
  credentials are disposable and local-only.
- Keep MOCK/SANDBOX/BLOCKED lower-third labels visible in their segments.
- If `docker compose` is unavailable, substitute native Go + local
  PostgreSQL (`docs/DEVELOPER_ONBOARDING.md` §3–4) with identical commands.
- Retake rule: expected outputs above are from verified runs; if a
  retake differs, re-record — do not edit narration to force a match.
