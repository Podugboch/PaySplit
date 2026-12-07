# Known Issues and Blockers (Phase 8)

Date: 2026-12-07. Severity reflects deployment impact, not just code
quality. Nothing below was hidden to obtain a green suite; external
blockers are carried forward verbatim from Phase 5/6 acceptance.

## External blockers (not code defects)

| # | Blocker | Impact | Unblock condition |
|---|---|---|---|
| B1 | Monnify Payment Simulator returns Cloudflare **HTTP 403** (`https://websim.sdk.monnify.com/?#/bankingapp`) | Approved simulated ₦1,000 salary deposit cannot be initiated; deposit→credit→split acceptance with Monnify pending | Monnify-side access restored / owner retries; then owner-approved simulated deposit |
| B2 | Monnify disbursement approval **PENDING** with Monnify | No live Monnify payout/MFA journey; Monnify routing eligibility correctly off | Monnify approval + MFA decision; then sandbox payout acceptance |
| B3 | No public webhook URL; Monnify sandbox deliveries unsigned | Live deposit webhook acceptance pending | Public HTTPS endpoint (deployment) + provider-side delivery config |
| B4 | Real cross-provider failover/failback acceptance not performed | Phase 6 acceptance stays PENDING | Sandbox routing enablement in isolated test + B2; automatic failover remains **disabled** until then |
| B5 | Brevo transactional email: **no Brevo sender implemented** (Log/SMTP/Resend only); no actual email sent | Email-verification *delivery* is mock-verified only | Owner approval to send a test email; decide Brevo-via-SMTP-relay vs new Brevo API sender |
| B6 | NIN-only sandbox journey not separately signed off (BVN journey is) | Assessment row partially verified | Owner approval for additional Bytid sandbox calls |
| B7 | `pg_dump`/`psql` absent on dev host; installing needs sudo (prohibited) | Backup/restore verified via Go logical-dump fallback only; ops scripts syntax-checked, not tool-exercised | Run restore drill on a host with client tools (documented in BACKUP_AND_RESTORE_GUIDE) |

## Known issues (code/tooling, severity-rated)

| # | Severity | Issue | Status |
|---|---|---|---|
| K1 | Low | `staticcheck` S1016 style note at `internal/kyc/bytid.go:396` (struct conversion style) | Open; no behavior impact |
| K2 | Low | Three unused helpers/fields in `tests/harness_test.go` (fake Monnify/Paystack hooks, one field) flagged U1000 | Open; test-only |
| K3 | Low | README is minimal (53 lines); new-developer onboarding needs `.env.example` + `docs/DEPLOYMENT.md` + OpenAPI alongside | **Closed in Phase 9** by the README rewrite (kept here as history) |
| K4 | Low | Postman collection (86 requests) vs OpenAPI (74 paths) parity is structural, not request-by-request asserted | Open; OpenAPI↔router parity *is* test-asserted |
| K5 | Medium (operational) | Single PostgreSQL instance: no HA/PITR on free tiers; alert evaluator lives in the worker (total worker loss pauses alerting); bcrypt makes login bursts CPU-bound (~2s median at 20-way concurrency on 4 cores); DB pool (10) queues above 10 concurrent DB-heavy requests | Documented since Phase 7; deployment-tuning items in DEPLOYMENT_READINESS_CHECKLIST. Not Phase 8 code defects |
| K6 | Low | Fixed-window rate limiter allows ~2× burst at window boundaries | Documented Phase 7 design trade-off |
| K7 | Medium (test stability) — **RESOLVED in Phase 10D.1** | `TestPhase7DBRateLimiterSharedAcrossInstances` flaked once in a full-suite run (2026-12-07, Phase 10C.4 verification; passes isolated ×3 and on full re-runs) — suspected fixed-window boundary timing under load | **Resolved (10D.1):** reproduced at `-count=30` (`allowed=7`) — root cause was clock-aligned 1s windows straddled by the 8-call loop (documented fixed-window behaviour; limiter itself correct). Test now injects a deterministic clock (exact-5 assertion preserved) plus an explicit boundary-reset phase; 50/50 deterministic passes. See `PHASE_10D1_CLOSURE_REPORT.md` §4/D-1 |
| K8 | Low (test stability, watch) | Three concurrent/timing-sensitive 10D.1 salary tests failed once in a full `./...` run under parallel-package CPU load, then passed isolated, package-alone, under `-race`, and in two subsequent full runs; no DATA RACE reports. Bounded-iteration job loops + goroutine timing on a 4-core shared box are the suspected mechanism (unproven without captured messages) | Soak/deadline-based waits in Phase 10E; do not weaken assertions. No product defect indicated |

## Explicitly not issues (verified absent in Phase 8)

- No Critical or High product defects found; govulncheck clean;
  gitleaks 0 findings in the repo tree (8 findings are the local
  gitignored `.env` only — expected, untracked, never printed).
- No fabricated provider evidence: every "sandbox verified" claim in
  Phase 8 docs traces to a prior recorded sandbox run; Phase 8 itself
  made **no** new external provider calls.
- No weakening of controls: MFA still enabled by default model,
  automatic failover still disabled, KYC ownership gates untouched by
  Phase 8 edits (Phase 8 product-code changes were dead-code removal
  only).

## Phase 5/6 acceptance carry-over

Phase 5: **PENDING**. Phase 6: **PENDING**. Phase 7: **ACCEPT
(engineering scope)**. Phase 8 does not upgrade 5/6; B1–B4 are the
exact conditions recorded in their acceptance reports.

## Addendum — Phase 9 completion blocker register (canonical B1–B15)

Supersedes the B-numbering above for submission purposes (old→new mapping
in parentheses). K3 is closed by the Phase 9 README rewrite; K1/K2/K4–K6
stand as written. **Phase 5 and Phase 6 acceptance remain PENDING.**

| # | Blocker | Unblock condition |
|---|---|---|
| B1 | Monnify simulator HTTP 403 (old B1) | Monnify-side access restored; owner retry |
| B2 | Actual salary deposit acceptance — simulated ₦1,000 deposit → credit → split E2E not yet accepted | B1 + owner-approved simulated deposit through the real path |
| B3 | Monnify disbursement approval (old B2) | Monnify approval |
| B4 | Actual payout and MFA acceptance (Monnify disbursement + MFA journey) | B3 + sandbox payout run; MFA model confirmed |
| B5 | External webhook delivery — live provider webhooks (old B3) | Public deployment (B14) + provider delivery config |
| B6 | Actual failover and failback acceptance (old B4) | Isolated sandbox routing acceptance; failover stays disabled until then |
| B7 | NIN sandbox acceptance (old B6) | Owner approval for additional Bytid sandbox calls |
| B8 | Brevo email delivery — no Brevo sender; SMTP relay untested; no real email sent (old B5) | Owner approval for test send + Brevo-vs-SMTP decision |
| B9 | PostgreSQL circuit-breaker fallback safety verification — shared-store fallback to local breakers is unit/integration-tested, but not yet verified in a deployed multi-instance setting | Multi-instance deployment drill (DB-coordination outage) |
| B10 | Full Git history secret audit before publication — preliminary scan clean (112 commits, `--all`, 0 findings, 2026-12-07); gate re-run after new commits is still required | Re-run on final history per `REPOSITORY_PUBLICATION_PLAN.md` |
| B11 | Actual pg_dump restoration with real client tools (old B7) | Host with `pg_dump`/`psql` (no sudo here) |
| B12 | GitHub Actions execution on GitHub (workflow ready, never run remotely) | First push + CI run |
| B13 | Repository publication (public) | Owner executes publication plan |
| B14 | Public API deployment | Owner deploys per `DEPLOYMENT_GUIDE.md` |
| B15 | Demonstration recording (script ready: `DEMO_VIDEO_SCRIPT.md`) | Record 3–5 min video |

Phase 9 fix recorded here for completeness: `scripts/simulate_paystack_webhook.sh`
gained the receiver-attribution field strict crediting requires (optional
5th argument); a local simulation is still flagged rather than credited
without provider-side verification — by design, not a new blocker.

## Addendum — Phase 10A/10B release blockers V1–V2 (CLOSED at engineering level in Phase 10E)

Confirmed by `SALARY_IDENTIFICATION_AUDIT.md` (harness-measured) and
designed against in `SALARY_IDENTIFICATION_DESIGN.md`. Both were
**release blockers** until Phase 10C implemented the design and the
regression tests passed. **Owner decision (Phase 10E, 2026-12-07):
engineering closure of V1 and V2 is approved** on the evidence in
`PHASE_10_ACCEPTANCE_REPORT.md`, `PHASE_10D_REGRESSION_REPORT.md` and
`PHASE_10D1_CLOSURE_REPORT.md`. B1–B15 above remain preserved unchanged.
No release carrying automatic/scheduled distribution should be made
without the Phase 10 gate; closure does not assert external acceptance.

| # | Blocker | Evidence | Unblock condition | Final state |
|---|---|---|---|---|
| V1 | Indiscriminate automatic distribution: any attributed dedicated-account credit (friend, reimbursement, bonus, mistaken payment) auto-splits and pays out under current rules, regardless of sender/purpose/amount/date | Audit A: friend's ₦500,000 (no sender evidence) → savings ₦50,000 + ₦100,000 payout; employer's later ₦500,000 splits again in full | 10C implements deposit classification + provenance gating (§§3–5 of design); R1–R5, R9, R13, R23 pass | **CLOSED (engineering), owner-approved 2026-12-07** |
| V2 | Provenance-blind scheduled distribution: `run_schedule` executes against total collection balance (or whole balance) irrespective of funds' origin | Audit C: unsplit attributed ₦500k later consumed by a due schedule (source=`scheduled`) | 10C scheduler provenance cap (§5.2 of design); R7 passes | **CLOSED (engineering), owner-approved 2026-12-07** |

## Addendum — Phase 10E release blockers B16–B17 (final prepublication gate)

Registered by the Phase 10E acceptance stage. **Not fixed in Phase 10E**
(documentation-only phase); both belong to the final prepublication
remediation gate. B1–B15 keep their numbers and are not renumbered.

| # | Blocker | Impact | Unblock condition |
|---|---|---|---|
| B16 | **Vulnerable default Go toolchain.** The environment's default `go1.26.0` toolchain has 32 standard-library advisories (all fixed in `go1.26.8`–`go1.26.11`); `govulncheck` reports them as reachable stdlib vulnerabilities. Against the cached `go1.26.11` toolchain the scan is clean, and no PaySplit-code vulnerability is reported in either run. | A build/deployment produced with the default toolchain ships known-vulnerable stdlib code paths (e.g. `net/http`, `crypto/x509`). | **RESOLVED (Stage A):** `go.mod` pins `go 1.26.11` + `toolchain go1.26.11`; Dockerfile uses `golang:1.26.11-alpine`; CI `setup-go` pins `1.26.11`; Render builds via the Dockerfile. Actual toolchain verified locally (`go version` → `go1.26.11`) and `govulncheck` re-run clean on it. Container/CI *execution* was not performed in Stage A and is not claimed. |
| B17 | **Cross-version payroll-source duplication.** The partial unique index covers `(user_id, provider, sender_fingerprint) WHERE is_active`, but fingerprints are HMAC-versioned: after key rotation the same sender account yields a different fingerprint, so an old active source can coexist with a new one for the same account. Matching still works through previous keys; scheduling/profile scoping may see duplicates. | Duplicate active payroll-source records after rotation; possible user confusion or double profile listing (no direct money loss observed). | **RESOLVED (Stage A):** migration 00016 stores the full equivalent-form set (`sender_fingerprints`) on sources and deposits; creation and reactivation check array overlap transactionally under a per-user row lock (`CreatePayrollSource`/`UpdatePayrollSource`), with the existing partial unique index as same-version backstop. Regression tests cover concurrency, rotation, legacy bare forms, ownership isolation, rollback, reactivation, detection, and the confirm-salary path. Pre-existing duplicates are detected read-only (`DetectDuplicatePayrollSources`) and remediated by deactivation only — never deletion/merge/reassignment. |

## Testing limitation retained (no root cause claimed)

K8 above (the uncaptured race-mode failure from Phase 10D) remains a
documented testing limitation. It was not reproducible in the full race
suite or a 65-execution race soak in Phase 10D.1, and no data-race report
exists in any retained log. It is **not** claimed root-caused or resolved;
the recommended mitigation is a longer soak in the prepublication gate.
