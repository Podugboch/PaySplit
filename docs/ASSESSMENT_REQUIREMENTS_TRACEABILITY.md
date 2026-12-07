# Assessment Requirements Traceability Matrix (Phase 8)

Date: 2026-12-07. Source requirements: the original Talent Nation
PaySplit backend assessment as restated in the Phase 1–8 briefs and the
pre-existing KYC traceability table (`docs/ASSESSMENT_TRACEABILITY.md`,
retained for the Bytid migration detail). Classification key:

- **Implemented + verified** — code exists and automated tests pass in
  this phase's final run (isolated DB + fakes unless sandbox says so).
- **Partially verified** — implemented, but evidence is mock-only,
  unit-only, or a named sub-case is unproven.
- **Missing** — no implementation found.
- **Externally blocked** — cannot be completed without credentials,
  approvals, a public URL, or provider-side enablement. Not claimed done.

Implementation ≠ acceptance: rows marked externally blocked or
partially verified do **not** count toward acceptance.

## 1. Authentication and accounts

| Requirement | Implementation | Endpoints | DB | Automated evidence | Sandbox evidence | Status | Blockers |
|---|---|---|---|---|---|---|---|
| Registration, login, logout | `internal/auth` (bcrypt, JWT access + opaque refresh) | `POST /v1/auth/register|login|logout` | `users`, `refresh_tokens` | `tests/api_test.go` auth suites; Phase 8 load login scenario (100/100) | n/a (local) | Implemented + verified | — |
| Access-token expiration | JWT TTL (`AccessTTL`), DB-backed tier/role re-checks | all bearer routes | `users` | auth suites | n/a | Implemented + verified | — |
| Refresh rotation + replay rejection | Rotating refresh tokens with peppered hashes, single-use | `POST /v1/auth/refresh` | `refresh_tokens` | `TestRefreshToken*` suites (rotation, replay rejected) | n/a | Implemented + verified | — |
| Password validation | Minimum-length policy (config), strict JSON decoding | register/reset | `users` | auth suites; config tests | n/a | Implemented + verified | — |
| Email verification flow | Verification tokens + resend endpoint; sender = Log/SMTP/Resend (`internal/notification`) | `POST /v1/auth/verify-email`, `/resend-verification`, `/forgot-password`, `/reset-password` | `users`, notification/outbox tables | auth + notification suites (mock/log sender) | **No actual email sent** | Partially verified | Sending a real test email needs owner approval; **no Brevo sender exists** — Brevo would run via its SMTP relay (`EMAIL_PROVIDER=smtp`) or needs a new sender. Clarify with owner before claiming Brevo. |
| Profile management | `internal/user` | `GET/PATCH /v1/users/me` | `users`, `audit_log` | user suites; Phase 8 `TestPhase8Security_MassAssignmentRole` (role smuggling rejected/ignored, admin still 403) | n/a | Implemented + verified | — |
| Unauthorized access / admin authorization | Bearer auth middleware, `RequireRole("admin")` groups | `/v1/admin/*` | `users.role` | admin-endpoint suites; Phase 7 admin-health test; Phase 8 mass-assignment test | n/a | Implemented + verified | — |
| Account ownership (BOLA) | Owner-scoped queries everywhere | wallets, beneficiaries, payouts, schedules, KYC | all user tables | Phase 8 `TestPhase8Security_BOLAWallet` (cross-user wallet + transactions → 404); per-resource ownership suites | n/a | Implemented + verified | — |
| Distributed auth rate limiting | PostgreSQL fixed-window limiter (Phase 7) | `/v1/auth/*`, authenticated `/v1/*` | `rate_limit_buckets` | `TestPhase7DBRateLimiterSharedAcrossInstances`; middleware unit tests | n/a | Implemented + verified | — |

## 2. KYC and identity security (Bytid)

| Requirement | Implementation | Endpoints | DB | Automated evidence | Sandbox evidence | Status | Blockers |
|---|---|---|---|---|---|---|---|
| BVN verification | `internal/kyc/bytid.go`, authoritative-record match required | `POST /v1/kyc/bvn` | `kyc_verifications`, identity fingerprints | `TestBytid*`, `TestKYCFlowAndWebhook`, `TestKYCSecurity*` | Real Bytid sandbox: mismatch rejected (`first_name_mismatch`), correct record → Tier 2+ (`KYC_FINAL_ACCEPTANCE_REPORT.md`) | Implemented + verified (sandbox) | Production strength still provider-dependent |
| NIN verification | same path, tier 1 (demographic only = Tier 1, no provisioning/payout privilege) | `POST /v1/kyc/nin` | same | `TestBytidSandboxOutcomes`, KYC suites | Sandbox demographic flow exercised; **full NIN-only acceptance journey not separately signed off** | Partially verified | Additional provider calls need owner approval (Phase 8 §4) |
| Demographic matching | Authoritative Bytid record vs registered profile; missing record fails closed | bvn/nin | `kyc_verifications` | mismatch/omit-record suites | Real sandbox mismatch rejection recorded | Implemented + verified | — |
| Identity fingerprint uniqueness | Versioned HMAC-SHA256 fingerprints (`KYC_IDENTITY_HMAC_KEY`), one identity per account | provisioning + KYC | `kyc_identity_fingerprints` (migration 00010) | `TestKYCSecurity_ConcurrentDuplicateClaims` (exactly 1 of N wins), fingerprint unit tests | Owner re-verified correctly after remediation | Implemented + verified | Key rotation is an ops procedure, not yet drilled live |
| Liveness | Hosted Bytid sessions, ownership-checked, atomic single-use claim | `POST /v1/kyc/liveness/sessions`, `GET …/{id}`, simulate (sandbox-only guard) | liveness session tables | `TestKYCSecurity_*` (replay, substitution, expiry) | Simulator pass recorded in sandbox | Implemented + verified (sandbox simulator) | Production liveness strength unproven by sandbox |
| Face matching | Face-match bound to passed liveness session or selfie-only (selfie ≠ liveness tier) | `POST /v1/kyc/{bvn,nin}/face-match` | `kyc_verifications` | `TestKYCBytidFaceMatch`, mismatch suffix-98 suites | Sandbox face-match → Tier 3 recorded | Implemented + verified (sandbox) | — |
| Failed liveness / facial mismatch / expired session rejection | Fail-closed tier handling | KYC routes + webhook | `kyc_verifications` | Dedicated suites per case | Each rejection recorded in sandbox report | Implemented + verified | — |
| Concurrent session replay / cross-user substitution | Atomic claim at submission; session bound to owner | liveness + face-match | session tables | `TestKYCSecurity_ConcurrentSessionReplaySingleUse`, substitution suites | n/a (mock) + sandbox replay rejected | Implemented + verified | — |
| Identity modification / KYC downgrade; stale JWT | Tier/fingerprint re-derived from DB per request; strict decoding | `PATCH /v1/users/me`, all authed | `users`, fingerprints | KYC remediation suites; Phase 8 mass-assignment test | n/a | Implemented + verified | — |
| Tier-based financial restrictions | Tier limits config; ownership ops require Tier ≥2 liveness-backed evidence | payouts, provisioning | `users.kyc_tier` | payout-blocking suites, tier-limit unit tests | Tier 1 sandbox account correctly cannot provision | Implemented + verified | — |
| Production rejection of sandbox simulation | Simulate endpoint guarded to sandbox/test environments | `POST /v1/kyc/liveness/{id}/simulate` | — | simulate-guard suites | n/a | Implemented + verified | — |

## 3. Wallet and ledger

| Requirement | Implementation | Endpoints | DB | Evidence | Status | Blockers |
|---|---|---|---|---|---|---|
| Wallet creation (collection/savings) | `internal/wallet`, created at registration | `GET /v1/wallets`, `…/{id}` | `wallets` | wallet suites | Implemented + verified | — |
| Balance retrieval, history, statement, receipts | Ledger-backed reads | `GET /v1/wallets/{id}`, `…/transactions`, `…/statement`, `…/receipts/{entryID}` | `ledger_transactions`, `ledger_entries` | wallet/ledger suites, receipt tests | Implemented + verified | — |
| Internal transfers, insufficient funds | Double-entry service with balance checks in-tx | splits/payouts execute paths | ledger tables | payout/split suites | Implemented + verified | — |
| Integer monetary precision | Kobo `int64` everywhere; no float money in ledger | — | ledger | `internal/money` + `tests/money_test.go` | Implemented + verified | — |
| Double-entry + immutability | Balanced entries, append-only; no update/delete paths for entries | admin reconciliation | ledger tables | reconciliation suites assert balance after every financial test (`requireLedgerBalanced`) | Implemented + verified | — |
| Concurrent balance mods / duplicate prevention / rollback | Row locks + idempotency + tx rollback | execute/payout/webhook paths | ledger, `idempotency_keys` | `TestConcurrentDepositProcessing`, `TestConcurrentPayoutRetriesReserveOnce`, crash suites | Implemented + verified | — |
| Balance reconciliation | `ledger.Reconcile` drift detection | `GET /v1/admin/ledger/reconciliation` | ledger | reconciliation suites | Implemented + verified | — |

## 4. Beneficiaries

| Requirement | Implementation | Endpoints | DB | Evidence | Status | Blockers |
|---|---|---|---|---|---|---|
| CRUD + ownership | `internal/beneficiary` | `GET/POST /v1/beneficiaries`, `GET/PATCH/DELETE …/{id}` | `beneficiaries` | beneficiary suites, BOLA suites | Implemented + verified | — |
| Bank account validation / resolution | Provider bank list + account resolution (Paystack `/bank/resolve`; Monnify validate) | `POST /v1/beneficiaries/resolve` | `beneficiary_provider_mappings` | F2 suites (`tests/f2_mapping_test.go`) | Implemented + verified **against fakes** | Real Monnify resolution in sandbox partially verified (read-only capabilities); live Monnify beneficiary resolution tied to disbursement approval |
| Provider-specific mappings | Verified mapping records per provider, recorded through normal beneficiary ops | beneficiary create/update | `beneficiary_provider_mappings` (00008) | F2 suites | Implemented + verified (mock) | Same as above |
| Invalid account / unsupported bank rejection | Fail-closed validation | beneficiary routes | — | negative suites | Implemented + verified | — |
| Duplicate protection | Unique per user+bank+account → 409 | `POST /v1/beneficiaries` | partial unique index | Phase 8 load probe: 20 concurrent duplicates → **1 accepted, 19×409** | Implemented + verified | — |

## 5. Salary collection and distribution

| Requirement | Implementation | Endpoints | DB | Evidence | Status | Blockers |
|---|---|---|---|---|---|---|
| Dedicated collection provisioning | Paystack dedicated accounts; Monnify reserved accounts (F1) with fingerprint-before-provisioning | `POST/GET /v1/payments/virtual-account` | `virtual_accounts` | F1 suites; **one real Monnify sandbox account** provisioned + read back (`SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md`) | Paystack: verified (fake + sandbox read-only). Monnify: partially verified | **No additional provisioning without owner approval**; simulator deposit blocked (403) |
| Incoming deposit → authoritative verification → wallet credit | Webhook + provider verification + dedicated-account attribution; discovery reconciliation | `POST /v1/webhooks/paystack|monnify` | `salary_deposits`, `webhook_events`, wallets/ledger | deposit/webhook/reconciliation suites; duplicate deposit credited once | Implemented + verified (mock/fake) | **Live deposit webhook + simulated ₦1,000 salary remain blocked** (403 simulator; sandbox deliveries unsigned/no public URL) |
| Split rules (fixed / percentage / combined), savings + beneficiary allocations, remainder, rounding | `internal/split` preview + execute | `POST /v1/split-rules`, `/v1/splits/preview`, `/v1/splits/execute`, executions | `split_rules`, `split_executions`, payouts | split suites incl. rounding/residual/total-validation cases | Implemented + verified | — |
| Automatic + manual distribution; concurrent triggers; duplicate prevention | Worker `process_salary_deposit` gated on owner-confirmed classification + provenance; idempotent execute; scheduler capped to identified funds | execute endpoint; worker jobs | `salary_deposits`, `provenance_entries`, `user_provenance_balances`, `jobs`, payouts | `TestConcurrentDepositProcessing`, two-worker exactly-once (Phase 7), crash-recovery suites, Phase 10 gate/lifecycle/ops/10D-10D.1 suites | Implemented + verified (mock/fake; owner confirmation mandatory because providers lack authenticated payroll-purpose evidence) | External salary-deposit sandbox acceptance (B1/B2) |
| Partial payout failure + recovery after restart | Per-payout independence, lease reclaim, dead-letter replay | worker; `POST /v1/admin/jobs/{id}/requeue` | `jobs`, `payouts` | crash-process + worker-resilience suites | Implemented + verified | — |
| Never debit user's external bank account | Design: PaySplit only receives into dedicated accounts and pays out from provider liquidity; no external debit/pull API anywhere | — | — | code audit of gateway surface (no debit operation exists) | Implemented + verified (by construction) | — |

## 6. Payment providers

| Requirement | Implementation | Evidence | Status | Blockers |
|---|---|---|---|---|
| Paystack auth, provisioning, banks, resolution, balance, verification | `internal/payment/paystack` client + adapter behind gateway | adapter/client unit suites; integration suites vs fake Paystack | Implemented + verified (fake + sandbox read-only checks) | Live Paystack sandbox transfer acceptance not re-run in Phase 8 (no new external calls made) |
| Monnify auth, banks, balance, reserved accounts | `internal/payment/monnify` | unit suites; **real sandbox**: auth/banks/balance read-only verified, one reserved account created+read back, duplicate-protection verified | Partially verified | Disbursement approval pending; simulator 403 |
| Monnify transfers / MFA journey | Adapter models `PENDING_AUTHORIZATION`; MFA never auto-submitted | mock MFA suites (`pendingAuthorizationNext`) | Partially verified (mock only) | **Externally blocked: approval + MFA** |
| Webhook authentication, duplicates, invalid rejection | HMAC verify (Paystack/Bytid), Monnify signature handling, event dedupe, durable async processing | webhook suites (duplicates credited once, forged rejected) | Implemented + verified | Live Monnify delivery requires public URL |
| Timeout / unknown outcomes / reconciliation / late + contradictory evidence | Ambiguous = `unknown`, funds stay reserved; reconciliation jobs; contradiction blocks settlement | routing/reconciliation/f3 suites | Implemented + verified | Real cross-provider acceptance pending |

## 7. Routing and failover safety

| Requirement | Implementation | Evidence | Status | Blockers |
|---|---|---|---|---|
| Eligibility, capabilities, health, funding freshness/reservations, bank compatibility | Routing engine + descriptors (`internal/payment/routing`, `internal/app` descriptor builder) | routing suites | Implemented + verified | — |
| Distributed circuit breakers | PostgreSQL-shared breakers (Phase 7) | `TestPhase7SharedCircuitBreaker` | Implemented + verified | — |
| Safe pre-submission-only failover | F3: only proven pre-submission rejections may fail over; submission-count asserts in tests | `tests/f3_regression_test.go`, routing suites | Implemented + verified | **Automatic failover stays DISABLED** outside isolated tests |
| No failover after ambiguous/MFA/unresolved; contradictory-evidence block | Intent-state machine gates | f3/routing suites | Implemented + verified | — |
| Cross-provider idempotency, late success | Canonical intent + per-attempt references | routing/idempotency suites | Implemented + verified | — |
| Manual retry restrictions, controlled failback, admin controls | Retry endpoints gated by intent state; admin routing endpoints | retry-safety suites; admin suites | Implemented + verified | Real failback acceptance pending (needs enabled sandbox routing + approvals) |

## 8. Infrastructure / deployment (Phase 7 carried into Phase 8)

| Requirement | Status | Notes |
|---|---|---|
| Multi-instance API/worker safety (DB rate limit, shared breakers, fenced jobs) | Implemented + verified | Phase 7 tests + Phase 8 process tests |
| API/worker/DB process kill recovery | Implemented + verified | Phase 8: `TestPhase8APIProcessKillRestart`, `TestPhase8DatabaseProcessInterruption`, `TestProcessCrashRecovery` |
| Backup/restore | Partially verified | Isolated logical-restore test passes; **real `pg_dump`/`psql` unavailable on this host** (no sudo) — scripts syntax-checked only |
| Deployment configs (Compose/Render/Dockerfile), CI | Implemented | YAML validated; CI workflow exists but cannot run here (no GitHub push permitted) |
| Observability: health endpoint, alerts, structured logs | Implemented + verified | `GET /v1/admin/health`, `operational_alerts` (00012) |

## 9. Documentation

| Requirement | Status | Notes |
|---|---|---|
| OpenAPI matches router | Implemented + verified | `TestOpenAPIMatchesRouter` passes; 74 paths, OpenAPI 3.1 |
| Postman matches endpoints | Partially verified | 86 requests; counts differ from OpenAPI (grouped variants) — endpoint-level parity asserted by router test only for OpenAPI |
| README onboarding | Partially verified | 53-line README is accurate but minimal; a new developer still needs `.env.example` + `docs/DEPLOYMENT.md` |
| No credentials in docs | Implemented + verified | Gitleaks: **0 findings outside the local gitignored `.env`** (see SECURITY_AUDIT_REPORT) |

## Summary counts

Implemented + verified: authentication core, KYC (except NIN journey
sign-off), wallet/ledger, beneficiaries (mock-grade provider evidence),
salary lifecycle (mock-grade), Paystack integration, routing safety,
infrastructure resilience, OpenAPI. Partially verified: Brevo/email
delivery, Monnify transfers/MFA, NIN sandbox journey, backup with real
`pg_dump`, Postman parity depth, README depth. Externally blocked:
simulated salary deposit (HTTP 403), live deposit webhooks (no public
URL), Monnify disbursement approval, real-money-free payout/MFA
acceptance, real cross-provider failover/failback. Missing: none found
for assessment-core requirements; a dedicated Brevo API sender is
absent (SMTP relay path exists) — recorded under email, not hidden.

## Phase 9 classification (submission view, 2026-12-07)

Phase 9 re-classifies the matrix above into submission vocabulary.
**Full assessment compliance is NOT claimed** — externally blocked and
pending rows remain open by definition.

| Class | Requirements |
|---|---|
| **Implemented and verified** | Auth core (register/login/rotation/replay/reset, profile, ownership, admin gating, distributed rate limiting); BVN KYC + demographic matching + fingerprint binding + liveness/face-match tiers (sandbox journey recorded); wallets/ledger/receipts/reconciliation; beneficiary CRUD + duplicate protection; salary lifecycle against providers as fakes (provision→verify→credit→split→payout, concurrency, recovery); Paystack integration (adapter + sandbox reads); routing/failover safety model (pre-submission-only, evidence gates — automated); PostgreSQL coordination, shared breakers, queue fencing; admin health/alerts; OpenAPI↔router parity; process-crash recovery (worker/API/DB SIGKILL) |
| **Implemented but partially verified** | NIN journey (demographic + tiering implemented/tested; standalone sandbox sign-off pending approval); Monnify adapter (reads + one reserved account sandbox-proven; transfers mock-only); Monnify/Paystack *live* webhook acceptance (needs public URL); backup/restore (isolated logical-restore verified; real `pg_dump` drill pending a tool-equipped host); Postman parity (structural; OpenAPI parity is test-asserted); README/onboarding depth (rewritten in Phase 9; untested by a truly external developer) |
| **Externally blocked** | Simulated Monnify salary deposit — simulator HTTP 403 (B1); Monnify disbursement + MFA acceptance — approval pending (B2); live deposit-webhook acceptance — no public URL (B3); real cross-provider failover/failback acceptance (B4, failover stays disabled) |
| **Pending** | Brevo live email send (needs owner approval + provider decision, B5); GitHub Actions execution on GitHub (workflow ready; push was out of scope); Render deployment (`render.yaml` blueprint ready, not deployed); `pg_dump`/`psql` restore drill (B7) |
| **Not implemented** | Dedicated Brevo API sender (generic SMTP sender exists; Brevo relay compatible but untested); Supabase Auth/Storage integration (PostgreSQL hosting compatible only); Gin framework (chi used instead — see TECHNICAL_DECISIONS §2); Redis (deliberately replaced by PostgreSQL coordination) |

Bottom line for assessors: the assessment-core backend is implemented
with strong automated evidence and partial sandbox evidence; the open
items are explicitly external (provider approval/access, public URL,
hosting decisions), not undisclosed code gaps.

## Phase 10 acceptance view (salary identification, 2026-12-07)

| Requirement | Status | Evidence |
|---|---|---|
| Never auto-distribute non-salary credits (V1) | Implemented + verified | Owner confirmation is the only route to `salary_eligible`; `TestSalaryIdGate_FriendThenEmployerLifecycle`, Phase 10D/10D.1 reports |
| Scheduler never spends unconfirmed funds (V2) | Implemented + verified | Identified-only, deficit-gated, skip-and-notify; `TestSalaryIdGate_SchedulerSkipAndPartial`, `TestPhase10D1_GlobalSuspensionSchedulerAndRecovery` |
| Provenance conservation (credit/consume/restore/reverse/cover) | Implemented + verified | `ReconcileProvenance` asserted in every lifecycle test; `PHASE_10D1_CLOSURE_REPORT.md` §5 |
| Reversal deficit visibility and suspension | Implemented + verified | Full/partial/duplicate/pre/post-distribution and fully externalised cases; no external recovery assumed |
| Multi-instance global suspension | Implemented + verified (mock/fake) | Durable DB control + fail-closed read; config disagreement, concurrency, scheduler, DB failure, fresh instance |
| Authenticated payroll-purpose evidence | **Not available from Paystack/Monnify as integrated** | Documented in the 10C.3 evidence audit; owner confirmation remains mandatory |
| Real sandbox salary deposit / webhook acceptance | **Externally blocked** | B1/B2/B5 (Monnify simulator 403, no public URL) |
| Vulnerable default toolchain (B16) | **Open release blocker** | `govulncheck` stdlib findings on go1.26.0; clean on go1.26.11 |
| Cross-version payroll-source duplication (B17) | **Open release blocker** | Versioned fingerprints + partial unique index analysis |

V1/V2 are closed at the engineering level with owner approval (Phase 10E);
this does not change any externally blocked row.
