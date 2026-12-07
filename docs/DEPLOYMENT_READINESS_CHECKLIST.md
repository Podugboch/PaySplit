# Deployment Readiness Checklist (Phase 8, updated through Phase 10E)

Date: 2026-12-07. This checklist assesses **sandbox/demo deployment
readiness**. It does **not** authorize deployment, real-money traffic,
or enabling failover/provisioning — each needs its own explicit owner
approval. No deployment was performed in Phases 8–10E.

## Code and tests

- [x] `gofmt -l .` clean; `go vet ./...` PASS; `go build ./...` PASS
- [x] `go test ./... -count=1` PASS (all packages; Phase 10E final run 178.6s)
- [x] Full `go test -race ./... -count=1` PASS, zero data races (Phase 10D.1; final run 341.7s)
- [x] Real-process tests PASS (worker SIGKILL, API SIGKILL/restart, DB SIGKILL/restart)
- [x] Migration rollback/reapply through 00015 within suite
- [x] gitleaks: 0 findings in repo tree (8 only in the gitignored local `.env`)
- [ ] govulncheck clean on a **patched** toolchain — **B16**: go1.26.0 reports 32 reachable stdlib advisories fixed in go1.26.8–go1.26.11; clean on go1.26.11
- [ ] Cross-version payroll-source uniqueness enforced transactionally + concurrency tests — **B17**
- [ ] CI workflow (`.github/workflows/ci.yml`) green on GitHub — **not yet run** (no push permitted); steps mirror local commands exactly

## Configuration and secrets

- [x] `.env.example` complete incl. Phase 6/7/10 keys (Monnify, KYC + salary-sender HMAC, alerts, suspension); production validation requires strong secrets + https `BASE_URL`
- [x] `.env` gitignored/untracked; checkpoints stored 0600 outside repo; no credentials in docs/OpenAPI/Postman (placeholders only)
- [ ] Production credentials provisioned — **deliberately not done** (no production keys in any phase)
- [x] `KYC_IDENTITY_HMAC_KEY` present locally (value never printed); rotation procedure documented in KYC runbook, not yet drilled live
- [x] `SALARY_SENDER_HMAC_KEY` (+ version/previous keys) documented and backed up with the DB; rotation procedure documented, not yet drilled live
- [x] Durable suspension control documented (`PUT /v1/admin/salary-identification/suspension`); per-instance config remains a fallback
- [x] Rollback procedure requires suspending automatic distribution first (never restoring unsafe legacy distribution)

## Providers and external acceptance (gates — do not skip)

- [ ] Monnify simulator deposit (₦1,000) — **blocked, HTTP 403** (B1)
- [ ] Live deposit webhook delivery — needs public HTTPS URL (B3)
- [ ] Monnify disbursement approval + MFA acceptance journey (B2)
- [ ] Real cross-provider failover/failback acceptance; automatic failover stays **disabled** until then (B4)
- [x] Paystack primary/default; Monnify secondary; MFA modeled enabled

## Infrastructure

- [x] Compose restart policies + memory limits; Render blueprint env-complete; Dockerfile reviewed (Phase 7)
- [x] PostgreSQL-coordinated rate limiting + shared circuit breakers; multi-instance API/worker safe (tested)
- [x] Admin health endpoint + durable ops alerts; structured logs/request IDs
- [x] Backup/restore scripts + runbooks; isolated-restore test passes via logical-dump fallback
- [ ] Restore drill with real `pg_dump`/`psql` on a tool-equipped host (B7)
- [ ] External uptime check on `/readyz` (alert evaluator depends on worker liveness — Phase 7 risk note)
- [ ] Tune `DB_MAX_CONNS` + bcrypt expectations for target host sizing (Phase 8 load findings: pool queues >10 concurrent; login bcrypt-bound on 4 cores)

## Data protection

- [x] No destructive changes to any active database in Phase 8; dev `.env` byte-identical to checkpoint (values compared by key, never printed)
- [x] Raw BVN/NIN never stored/logged (masked + HMAC fingerprints only)
- [x] Ledger immutability + reconciliation asserted after every financial test

## Phase 10 acceptance state

- [x] V1/V2 remediated and regression-audited (Phase 10D/10D.1); engineering closure owner-approved in Phase 10E
- [x] Durable multi-instance suspension verified (config disagreement, concurrency, scheduler, DB failure, restart)
- [x] Reversal monitoring fair progress across >50 deposits (durable marks, outage, rotation, restart)
- [x] Reversal accounting full/partial/duplicate/pre/post-distribution/fully externalised
- [ ] B16 patched toolchain verified everywhere **(open)**
- [ ] B17 transactional cross-version payroll-source uniqueness **(open)**

## Recommendation

**Sandbox/demo deployment: READY to proceed once the owner chooses a
host and completes the unchecked external items above that apply to
the chosen scope.** Production real-money readiness: **NOT READY** —
B1–B4 must close, Phase 5/6 acceptance must be formally reissued, and the
B16/B17 prepublication remediation gate must pass first. Phase 10 is
accepted at the engineering level; no 10D.1 code blocker remains.
