# PaySplit — Stage A Prepublication Remediation & Security Audit Report

Date: 2026-12-07. Scope: **Stage A only**. No publication or deployment
was performed. No commits, branches, pushes, PRs, history rewrites, or
deploys were made. `.env` was not changed. No migration was applied to any
active database (only to ephemeral embedded-PostgreSQL test instances), no
external provider calls were made, and no real-money transaction was
initiated. Automatic failover remains **disabled**
(`ROUTING_AUTO_FAILOVER_ENABLED=false`) and Monnify MFA remains **enabled**
(`MONNIFY_MFA_ENABLED=true`), both verified in configuration defaults.

Phase 10's engineering acceptance and the V1/V2 engineering closure are
preserved unchanged. This stage resolves the two Phase 10E release
blockers, **B16** (Go toolchain security) and **B17** (cross-version
payroll-source uniqueness), audits the repository read-only, and prepares
—but does not execute—the publication sequence.

---

## 1. Checkpoint integrity

A secure checkpoint was created **before** any Stage A edit:

| Item | Value |
|---|---|
| Location | `/home/recoding/paysplit-checkpoints/stagea-20261207/` (dir mode `0700`) |
| Archive | `paysplit-pre-stagea.tar.gz` (mode `0600`, 2,373,019 bytes) |
| Archive SHA-256 | `6451589949f818d22064c607a5b25b618e0db9bbaa659c3562700c14cae9b54c` |
| Contents | Full working tree: tracked files, all uncommitted modifications, all untracked (non-ignored) files, `.git/`, and `.env`. Excluded only regenerated tool cache: `.aider.tags.cache.v4/` |
| Sidecars | `git-status.txt`, `worktree-manifest.txt`, `tracked-files.txt`, `git-log-head.txt`, `env.sha256.source` (hash only — `.env` content was never printed) |
| Predecessors preserved | `~/paysplit-checkpoints/phase1…phase10e-20261207/`, `publication-20261207/`, `kyc-remediation-20261206/`, `~/paysplit-phase6-checkpoint/`, `~/paysplit-backup-20261205/`, `~/paysplit-backup-v2/` — all untouched |

**Restoration verified:** the archive was extracted to
`stagea-20261207/restore-test/` and every file (3,223 files including
`.git` objects) was SHA-256-compared against the live tree:

- Mismatched/missing files: **0**
- `.env` SHA-256 (source and restored): `db197fce2c897453090e122ebaee4f94482aece31b93648dd0ebf25b9abb1550` — **byte-identical**

Every Phase 1–10 achievement and every previous checkpoint is preserved.

## 2. Exact files changed in Stage A

Only the files below were modified or created by Stage A. (The tree also
carries extensive pre-Stage-A uncommitted work — roughly 48 modified
tracked files and ~170 untracked files from Phases 1–10 — which Stage A
did not alter except where listed.)

| File | Change |
|---|---|
| `go.mod` | `go 1.26.0` → `go 1.26.11`, added `toolchain go1.26.11` (B16) |
| `go.sum` | `go mod tidy` bookkeeping under 1.26.11: `embedded-postgres` → direct require; `goleak` checksum lines added |
| `Dockerfile` | `golang:1.26-alpine` → `golang:1.26.11-alpine` (B16) |
| `.github/workflows/ci.yml` | `setup-go` `go-version: "1.26"` → `"1.26.11"` (B16) |
| `migrations/00016_payroll_source_fingerprint_uniqueness.sql` | **New.** `sender_fingerprints text[]` on `payroll_sources` + `salary_deposits`, singleton backfill, GIN indexes, reversible Down (B17) |
| `internal/salaryid/senderkeys.go` | Added `AllFingerprints` (full key-ring form set) + `FingerprintForms` (B17) |
| `internal/salaryid/models.go` | `PayrollSource.Fingerprints` field, `json:"-"` (B17) |
| `internal/salaryid/service.go` | Transactional overlap check under per-user row lock in `CreatePayrollSource`; read-only `DetectDuplicatePayrollSources`; evidence snapshot persists deposit form set (B17) |
| `internal/salaryid/classify.go` | Reactivation overlap check in `UpdatePayrollSource`; `ListPayrollSources` loads form sets; `ConfirmSalary` passes the deposit form set into source creation (B17) |
| `internal/salaryid/handlers.go` | `createSource` supplies `AllFingerprints(...)` (B17) |
| `internal/salaryid/payroll_uniqueness_test.go` | **New.** 8 B17 regression subtests (§4) |
| `tests/phase10c1_test.go` | Expected latest migration version 15 → 16 (one assertion, required by 00016) |
| `README.md` | B16/B17 bullets updated to Stage-A-resolved status; migration range 00001–00016; pseudocode doc-index line (pre-existing Stage-A-adjacent edits from the prior turn retained) |
| `docs/KNOWN_ISSUES_AND_BLOCKERS.md` | B16/B17 rows marked RESOLVED (Stage A) with evidence pointers |
| `docs/PSEUDOCODE.md` | Migration range/table + §9.5.3 updated for 00016/B17 (file created in the prior turn; Stage-A edits are the 00016/B17 deltas) |
| `docs/ARCHITECTURE.md` | Migration range 00001–00016 (one line) |
| `docs/PREPUBLICATION_AUDIT_REPORT.md` | **New.** This report |

No other files were changed. In particular: no `.env` change, no config
default changes (failover/MFA defaults untouched), no provider, ledger,
payout, routing, or deployment-logic changes.

## 3. B16 — Go toolchain security: evidence

**Problem (restated):** the environment default `go1.26.0` carries 32
reachable stdlib advisories fixed in `go1.26.11`; `govulncheck` reported
them against builds produced with the default toolchain.

**Remediation:** pin **Go 1.26.11** consistently, using the existing
home-directory installation (the module-cache toolchain at
`~/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.11.linux-amd64` — no
sudo, no system package changes):

| Surface | Pin |
|---|---|
| `go.mod` | `go 1.26.11` + `toolchain go1.26.11` (any `go build` with `GOTOOLCHAIN=auto` selects ≥1.26.11, exactly 1.26.11 where the directive applies) |
| Local home toolchain | `~/go/pkg/mod/golang.org/toolchain@…go1.26.11…/bin/go` |
| `Dockerfile` | `golang:1.26.11-alpine` (tag verified to exist upstream: Docker Hub registry API returned HTTP 200) |
| GitHub Actions | `actions/setup-go` `go-version: "1.26.11"` |
| Render (`render.yaml`) | Uses the Dockerfile (`runtime: docker`) — inherits the 1.26.11 pin; no separate Go version exists there |

**Actual toolchain verified, not merely declared:** builds/tests were run
with the 1.26.11 binary first on `PATH`; `go version` and `go env
GOVERSION` both reported `go1.26.11` for every verification command in
§8. (An initial `govulncheck` attempt that mixed the system `go1.26.0`
binary with the 1.26.11 toolchain tree failed to load packages; re-running
with the 1.26.11 `go` binary on `PATH` produced the clean result below.
The distinction is recorded here rather than papered over.)

**Result:** `govulncheck ./...` on go1.26.11 → **"No vulnerabilities
found"** (exit 0), run twice (before and after the full test battery).

**Not claimed:** container execution (the Docker daemon socket is not
accessible without root in this environment — `permission denied`;
`docker build` was therefore **not** run) and CI execution (GitHub
Actions has never run for this repo — B12 remains open). Both must be
proven by their first real execution in Stage B; the pins above are
what those executions will use.

## 4. B17 — Cross-version payroll-source uniqueness: evidence

**Problem (restated):** fingerprints are HMACs, so after a sender-HMAC key
rotation the same sender account mints a different fingerprint. The
partial unique index on `(user_id, provider, sender_fingerprint) WHERE
is_active` could not see across versions, so two ACTIVE payroll sources
for one sender identity could coexist.

**Design (migration 00016 + service enforcement):**

- Every payroll source and every deposit now stores `sender_fingerprints`:
  the full set of equivalent forms of that sender identity (versioned +
  bare hex for the current key and every retained previous key), minted
  while the raw account number is available (source creation; deposit
  evidence snapshot). Migration backfill sets the singleton
  `{stored fingerprint}` — no existing row is deleted, merged, or
  reassigned, and all deposit→source references and provenance history
  are untouched.
- `CreatePayrollSource` (used by both the HTTP create path and the
  confirm-salary auto-create path) now, **inside the caller's
  transaction**: locks the user row `FOR UPDATE` (serializing creators
  per user across instances — the same pattern as the split-rules cap),
  rejects with `ErrConflict` if any ACTIVE source for the same
  user+provider has a form set overlapping the candidate set (array
  overlap `&&`, plus primary-fingerprint belt-and-braces), otherwise
  inserts with the full candidate set. The pre-existing partial unique
  index remains as a same-version backstop.
- `UpdatePayrollSource` runs the identical locked overlap check
  (excluding self) whenever `is_active=true` is supplied, so a superseded
  source cannot be reactivated into a duplicate.
- Ownership isolation is inherent: locks, overlap queries, and indexes
  are all scoped by `(user_id, provider)`; another user's identical sender
  remains perfectly legal. Raw account numbers are still never stored —
  only HMAC forms.

**Detection & safe remediation (existing duplicates):**
`Service.DetectDuplicatePayrollSources` reports every group of ACTIVE
sources (per user+provider) whose form sets overlap, with the oldest /
newest ids and a `RecommendedID` (newest). It is strictly read-only.
Remediation for any group it finds in a live database: **deactivate the
superseded rows** (`is_active=false` via the existing owner-scoped
soft-delete / admin action), keeping the newest active. Never delete,
merge, or reassign rows: deposits referencing a deactivated source keep
their `payroll_source_id`, and provenance entries remain intact; already
-identified funds are unaffected (deactivation blocks only *new*
allocations naming that source). Limitation, stated plainly: rows minted
before migration 00016 carry only their own stored form, so a
pre-existing cross-version duplicate pair whose forms share nothing
detectable (e.g. `v1:…` vs `v2:…` with neither bare form retained) cannot
be proven duplicate from stored data alone — the raw account numbers no
longer exist by design. For those, the safe procedure is owner review of
same-user/same-provider/same-bank/similar-display-name active pairs
(created_at ordering) and deactivation of the superseded candidate. No
detection was run against any active database in Stage A (per the
no-migration/no-active-DB restriction); the detector is proven by test
below and can be run read-only by the owner at deployment time.

**Tests** (`internal/salaryid/payroll_uniqueness_test.go`, embedded
PostgreSQL; all 8 subtests PASS):

| Subtest | Proves |
|---|---|
| `concurrent_creation_exactly_one_active` | 8 concurrent creators (same user/account): exactly 1 success, 7 `ErrConflict`, exactly 1 active row |
| `rotation_duplicate_rejected` | Created under v1; after rotating to v2 (v1 retained as previous), re-creation of the same account is rejected; a different account still succeeds |
| `legacy_bare_duplicate_rejected` | Pre-versioning bare-hex row (post-00016 backfill shape) blocks creation under the rotated key ring |
| `ownership_isolation` | Two users may each hold an active source for the identical sender account |
| `rollback_leaves_no_row` | Forced tx rollback after insert leaves 0 rows and releases the lock (retry succeeds) |
| `reactivation_conflict` | Deactivating the old source, creating its rotated successor, then reactivating the old one → `ErrConflict`, old stays inactive |
| `detect_duplicates_readonly` | Detector finds a manufactured overlapping pair, recommends the newest, and mutates nothing |
| `confirm_salary_source_creation_conflict` | End-to-end: deposit evidence snapshotted under the rotated ring cannot auto-create a duplicate source on owner confirmation |

The one pre-existing test that asserted the old latest-migration version
(`TestPhase10C1MigrationBackfillAndRollback`, expected 15) was updated to
16 — the migration-advance assertion only; its backfill/rollback
semantics are unchanged and pass.

## 5. Git history & repository security audit (read-only)

Method: `gitleaks` (installed into the home GOPATH; run with `--redact`
so no secret value was ever printed), `git log --all`, `git ls-files`,
`git ls-remote`, and targeted greps over a staged copy of the publishable
file set. No history was rewritten and no branch was deleted.

| Check | Result |
|---|---|
| Working-tree/publishable set (111 tracked + 177 untracked = 288 files, ~1.06 MB) | **0 leaks** (`gitleaks detect --no-git --redact`) |
| Full history, all refs (`gitleaks detect --log-opts="--all"`) | **0 leaks** — 396 commits scanned, ~3.07 MB |
| `.env` tracked? | **Never.** `git ls-files -- .env` empty; `git log --all --oneline -- .env` empty; `git rev-list --objects --all \| grep ' \.env$'` = 0 objects. `.gitignore` covers `.env` and `.env.*` (except `.env.example`) |
| `.env.example` | Placeholders only (`change-me-…`, empty provider keys) — publishable |
| Private keys / certs in publishable set | None (`BEGIN…PRIVATE KEY` scan clean; no `.pem`/`.key` files tracked) |
| Database dumps / logs | None tracked or untracked-publishable (migrations are schema SQL, not dumps) |
| Credential-shaped strings | All hits classified false positives: Go error-variable names (`ErrInvalidToken`, `ErrWeakPassword`, SQL `fencing_token =`, pseudocode `token =`), and shell-snippet guards (`${VAR:?…}`, `PAYSTACK_SECRET_KEY=` with no `sk_…`/`uvk_…` prefix). No value was printed during classification |
| Personal information | Only placeholder emails (`@paysplit.local`, `@example.com`, test fixtures); author/copyright in `LICENSE` is public-by-design. No real addresses, phone numbers, or identity numbers found |
| Branches | 288 local branch names, 286 remote-tracking refs, **0 tags**. ~285 one-file `feat/…`, `docs/…`, `test/…`, `chore/…`, `deploy/…`, `ci/…` branches pre-exist locally **and** on `origin` (pushed in earlier phases; they are part of the `--all` history scanned clean above) |
| Backup branches | `backup/paysplit-full-20261205` and `backup/paysplit-pre-v2-20261206` exist **locally only** (absent from `origin`) — must remain unpushed unless separately audited |
| Largest tracked files | `docs/openapi.yaml` 85 KB, Postman collection 60 KB, `internal/payout/service.go` 58 KB — no binaries, no oversized blobs |
| Remotes | Single `origin` = `github.com/Podugboch/PaySplit` |

**Local-only (ignored, never publishable) findings — distinct from
committed/publishable findings:** the ignored set is exactly six files:
`.env` (real secrets; integrity-verified by hash in §1, content never
printed or scanned into any report), `.aider.chat.history.md`,
`.aider.input.history` (tool chat/input history — private), and
`.aider.tags.cache.v4/{cache.db,cache.db-shm,cache.db-wal}` (generated
cache). There are **no** committed or publishable findings.

## 6. Publication inventory

Every project file classified (final list in Appendix A):

| Class | Count | Contents |
|---|---|---|
| **Publishable** | 289 (288 + this report) | All tracked files (111) + all untracked non-ignored files (177 + this report): Go sources/tests, migrations 00001–00016, docs, Postman, scripts, Dockerfile, compose, `render.yaml`, CI, `.gitleaks.toml`, `.env.example`, `Makefile`, `LICENSE`, README. The publishable-set secret scan in §5 covered exactly this set (pre-report) with 0 findings |
| **Private (never publish)** | 3 | `.env`; `.aider.chat.history.md`; `.aider.input.history` |
| **Generated (exclude)** | 3 | `.aider.tags.cache.v4/cache.db{,-shm,-wal}` (regenerable tool cache). No build binaries or coverage artifacts exist in the tree |

## 7. Proposed publication sequence (prepared, NOT executed)

This retains `docs/REPOSITORY_PUBLICATION_PLAN.md` (one file per branch /
commit / PR, integration-branch-first, never directly to `main`), with
Stage A deltas folded in. **No step below has been executed.**

0. **Preflight (Stage B):** confirm this report's checkpoint; re-run
   history gitleaks on the final history immediately before the first
   push of new commits; run the read-only duplicate detector against the
   target database **before** migration 00016 is applied anywhere live,
   and record the result.
1. **T0 — hygiene/toolchain first:** `.gitleaks.toml`, `.github/workflows/ci.yml`
   (now pinning Go 1.26.11), `go.mod`, `go.sum`, `.env.example`,
   `scripts/*`. Rationale: CI with the patched toolchain must exist
   before any later PR relies on its govulncheck verdict.
2. **T1 — schema, strict numeric order:** `migrations/00001…00015`,
   then **`00016_payroll_source_fingerprint_uniqueness.sql`** (Stage A),
   `migrations/embed.go` last. Each migration is additive and test-safe
   alone (00016's Down drops only its own columns/indexes).
3. **T2 — leaf utilities:** `internal/money`, `internal/config`,
   `internal/database`, `internal/httpx`, `internal/logging`.
4. **T3 — domain cores**, including the B17 files in dependency order:
   `internal/salaryid/models.go` → `senderkeys.go` → `service.go` →
   `classify.go` → `handlers.go` → `detector.go`/`controls.go`/
   `activation.go`/`restore.go` (others in the plan's order).
5. **T4–T6** exactly as the existing plan (providers → orchestration →
   wiring/entrypoints). Build goes green at T6.
6. **T7 — tests:** `internal/**/*_test.go` (including
   `payroll_uniqueness_test.go` with its package), then `tests/*`
   (harness first). The updated `phase10c1_test.go` version assertion
   (16) must land **in the same tier sequence after** 00016, never before.
7. **T8 — docs/assets last:** `docs/*` one per PR — with
   `docs/PREPUBLICATION_AUDIT_REPORT.md` merged **last**, since it cites
   the final tree — plus `README.md`, `docs/openapi.yaml`, `postman/*`,
   `Dockerfile` (1.26.11 pin), `docker-compose.yml`, `render.yaml`,
   `Makefile`.
8. **Tier gates:** `gofmt -l . && go vet ./... && go build ./... &&
   go test ./... -count=1` (+ govulncheck on 1.26.11) green at every tier
   boundary before opening the next tier. Then the mandatory
   pre-publication history audit, then the single deliberate
   integration→`main` step with explicit owner sign-off.

**Dependency risks that must be managed in Stage B:**

- **Pre-existing per-file remote branches (highest risk):** ~285
  `feat/…`/`docs/…`/`test/…` branches already exist on `origin` with
  earlier snapshots of their files. Merging them as-is would publish
  stale content and regress the current verified tree. Each branch's
  single file must first be refreshed to the final content (and its
  commit re-scanned) — or the branches deleted and recreated per file.
  Do not bulk-merge.
- **No Go file merges independently to `main`:** the module compiles
  only as a whole; per-file PRs are safe only against the integration
  branch (red inside a tier, green at tier boundaries), exactly as the
  existing plan states.
- **00016 ordering:** the B17 service code references the new columns at
  runtime (compiles without them, fails at runtime against a
  pre-00016 database) — so 00016 must be applied by migration before
  the B17 code runs anywhere live; and `phase10c1_test.go`'s version
  assertion must not precede it.
- **Backup branches** (`backup/paysplit-full-20261205`,
  `backup/paysplit-pre-v2-20261206`) stay local-only; exclude them from
  every push refspec.
- **`.env`, aider histories, caches** (§6) must never enter any branch:
  they are ignored, and the per-PR secret scan is the backstop.

## 8. Complete regression results (all on the actual go1.26.11 binary)

| Check | Command | Result |
|---|---|---|
| Toolchain identity | `go version` / `go env GOVERSION` (1.26.11 binary first on PATH) | `go1.26.11 linux/amd64` |
| Format | `gofmt -l .` | Clean (no output) |
| Vet | `go vet ./...` | PASS |
| Build | `go build ./...` + api/worker binaries | PASS |
| Full tests | `go test ./... -count=1` (306 test functions incl. new B17) | **PASS** — all packages `ok` (first run: 1 expected failure, the migration-version assertion, fixed to 16; targeted re-run PASS; full re-run PASS) |
| Full race | `go test -race ./... -count=1` | **PASS** — no data races |
| govulncheck | `govulncheck ./...` (go1.26.11) | **No vulnerabilities found** (×2) |
| Secret scan (publishable tree) | `gitleaks detect --no-git --redact` on the 288-file publishable set | **0 leaks** |
| Secret scan (history) | `gitleaks detect --log-opts="--all" --redact` | **0 leaks**, 396 commits |
| OpenAPI ↔ router parity | `TestOpenAPIMatchesRouter` (in full suite) | PASS (74 paths) |
| Postman ↔ OpenAPI parity | Stage-A path audit: 86 Postman requests, every path present in OpenAPI (the 3 routing-admin URLs use literal `monnify` for `{provider}`) | PASS at path level (request-by-request parity remains K4, unchanged) |
| Container build | `docker build` | **NOT RUN** — daemon socket permission denied without root; Dockerfile pin updated and tag `golang:1.26.11-alpine` verified to exist upstream (HTTP 200). Not claimed as executed |
| CI execution | GitHub Actions | **NOT RUN** — never executed remotely (B12); workflow updated to the 1.26.11 pin only |

**V1/V2 and financial-invariant reconfirmation:** the full suite above
re-executes the Phase 10C/10D/10E salary-identification, provenance,
gate, lifecycle, and operations tests (owner-confirmation gating,
identified-only scheduling, deficit handling, no double submission,
balanced-ledger checks) — all green, plus the 8 new B17 subtests. No
control was weakened: tier gates, failover-disabled, and MFA-enabled
defaults are unchanged (verified in `internal/config` defaults and
`.env.example`).

**Documentation/deployment consistency:** migration range now reads
00001–00016 in README/PSEUDOCODE/ARCHITECTURE; B16/B17 statuses updated
in README + `KNOWN_ISSUES_AND_BLOCKERS.md`; Go pins agree across
`go.mod`, Dockerfile, CI, and (via Dockerfile) Render. Historical phase
reports that truthfully record `go1.26.0` runs were left byte-unchanged
as evidence of their time.

## 9. Remaining blockers (B1–B17 register preserved)

B1–B15 are preserved verbatim in `docs/KNOWN_ISSUES_AND_BLOCKERS.md` and
remain open exactly as registered (Monnify simulator 403, deposit/payout
acceptance, disbursement approval, MFA acceptance, live webhooks,
failover acceptance, NIN acceptance, Brevo email, multi-instance breaker
drill, post-commit history-scan gate, pg_dump drill, CI execution,
publication, public deployment, demo recording). V1/V2 remain closed at
engineering level (owner-approved); external acceptance remains open.

| ID | Status after Stage A |
|---|---|
| B16 | **Resolved** (§3) — pins + verified toolchain + clean govulncheck. Residual: first container build and first CI run still owe execution proof (tracked under B12/deployment, not B16) |
| B17 | **Resolved** (§4) — transactional cross-version uniqueness + 8 regression tests + read-only detector. Residual: detector must be run (read-only) against the live database before 00016 is applied there; pre-00016 cross-version pairs with no shared form may need owner review (§4) |
| K8 | Retained as documented testing limitation (not root-caused; Stage A full race run was clean, which is evidence but not a root cause) |
| K1/K2/K4–K6 | Unchanged, low/operational, as registered |

## 10. Stage B readiness recommendation

**Recommendation: READY for Stage B, conditional on the owner approving
execution.** Stage A's gates that could be executed locally are green:
checkpoint/restore verified, B16/B17 remediated with evidence, full
tests + race + govulncheck + secret scans clean, parity verified.

Stage B must still, in order: (1) refresh or recreate the stale per-file
branches (§7 risk #1) — never bulk-merge them; (2) run the first CI
execution and container build in their real environments and record the
results (B12); (3) run `DetectDuplicatePayrollSources` read-only against
the deployment database and apply the deactivation-only remediation if
needed, then apply migration 00016 there; (4) re-run the full-history
gitleaks gate on the final history after the new commits exist (B10);
(5) only then execute the tiered one-file PR sequence.

**Stop point honored:** no Git mutation, publication, or deployment has
been performed. Awaiting explicit owner approval before any Stage B
action.


---

## Appendix A — Publishable-file inventory (289 files)

Generated from `git ls-files` + `git ls-files --others --exclude-standard` at the close of Stage A. Private/generated exclusions: §6.

```text
.env.example
.github/workflows/ci.yml
.gitignore
.gitleaks.toml
Dockerfile
LICENSE
Makefile
README.md
cmd/api/main.go
cmd/payout-audit/main.go
cmd/worker/main.go
docker-compose.yml
docs/API_CURL_EXAMPLES.md
docs/ARCHITECTURE.md
docs/ASSESSMENT_REQUIREMENTS_TRACEABILITY.md
docs/ASSESSMENT_SUBMISSION_CHECKLIST.md
docs/ASSESSMENT_TRACEABILITY.md
docs/AUTOMATIC_FAILOVER_POLICY.md
docs/BACKUP_AND_RESTORE_GUIDE.md
docs/CIRCUIT_BREAKER_DESIGN.md
docs/COMPREHENSIVE_TEST_REPORT.md
docs/CROSS_PROVIDER_IDEMPOTENCY.md
docs/DEMO_VIDEO_SCRIPT.md
docs/DEPLOYMENT.md
docs/DEPLOYMENT_ARCHITECTURE.md
docs/DEPLOYMENT_GUIDE.md
docs/DEPLOYMENT_READINESS_CHECKLIST.md
docs/DEVELOPER_ONBOARDING.md
docs/DISASTER_RECOVERY_RUNBOOK.md
docs/END_TO_END_TEST_REPORT.md
docs/FAILOVER_RECOVERY_RUNBOOK.md
docs/FINAL_AUDIT.md
docs/FINAL_PROJECT_REPORT.md
docs/FINAL_TESTING_SUMMARY.md
docs/FINANCIAL_INTEGRITY_TEST_REPORT.md
docs/INCIDENT_RESPONSE_RUNBOOK.md
docs/INFRASTRUCTURE_FAILURE_TEST_REPORT.md
docs/INFRASTRUCTURE_RESILIENCE_ARCHITECTURE.md
docs/KNOWN_ISSUES_AND_BLOCKERS.md
docs/KYC_FINAL_ACCEPTANCE_REPORT.md
docs/KYC_IDENTITY_OWNERSHIP_AUDIT.md
docs/KYC_IDENTITY_OWNERSHIP_REMEDIATION.md
docs/KYC_PROVIDER_MIGRATION.md
docs/KYC_REVERIFICATION_RUNBOOK.md
docs/KYC_SECURITY_ARCHITECTURE.md
docs/KYC_SECURITY_TEST_REPORT.md
docs/OBSERVABILITY_AND_ALERTING.md
docs/PAYMENT_GATEWAY_ARCHITECTURE.md
docs/PAYMENT_RESILIENCE.md
docs/PAYMENT_ROUTING_ARCHITECTURE.md
docs/PERFORMANCE_TEST_REPORT.md
docs/PHASE_10C1_IMPLEMENTATION_REPORT.md
docs/PHASE_10C2_IMPLEMENTATION_REPORT.md
docs/PHASE_10C3_IMPLEMENTATION_REPORT.md
docs/PHASE_10C4_IMPLEMENTATION_REPORT.md
docs/PHASE_10C5_IMPLEMENTATION_REPORT.md
docs/PHASE_10D1_CLOSURE_REPORT.md
docs/PHASE_10D_REGRESSION_REPORT.md
docs/PHASE_10E_DELIVERY_REPORT.md
docs/PHASE_10_ACCEPTANCE_REPORT.md
docs/PHASE_2_TEST_REPORT.md
docs/PHASE_3_TEST_REPORT.md
docs/PHASE_4_TEST_REPORT.md
docs/PHASE_5_6_FINAL_AUDIT.md
docs/PHASE_5_6_OUTSTANDING_TASKS.md
docs/PHASE_5_6_REMEDIATION_REPORT.md
docs/PHASE_5_FINAL_ACCEPTANCE.md
docs/PHASE_5_TEST_REPORT.md
docs/PHASE_6_FINAL_ACCEPTANCE.md
docs/PHASE_6_TEST_REPORT.md
docs/PHASE_7_ACCEPTANCE_REPORT.md
docs/PHASE_8_ACCEPTANCE_REPORT.md
docs/PHASE_9_DELIVERY_REPORT.md
docs/PREPUBLICATION_AUDIT_REPORT.md
docs/PROGRESS.md
docs/PROVIDER_ADAPTER_CONTRACT.md
docs/PROVIDER_CAPABILITIES.md
docs/PROVIDER_HEALTH_MONITORING.md
docs/PROVIDER_LIQUIDITY_MANAGEMENT.md
docs/PSEUDOCODE.md
docs/RECONCILIATION_STRATEGY.md
docs/REPOSITORY_PUBLICATION_PLAN.md
docs/RETRY_POLICY.md
docs/SALARY_IDENTIFICATION_AUDIT.md
docs/SALARY_IDENTIFICATION_DESIGN.md
docs/SECONDARY_PROVIDER_CONFIGURATION.md
docs/SECONDARY_PROVIDER_EVALUATION.md
docs/SECONDARY_PROVIDER_INTEGRATION.md
docs/SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md
docs/SECURITY_AND_FINANCIAL_SAFETY.md
docs/SECURITY_AUDIT_REPORT.md
docs/TECHNICAL_DECISIONS.md
docs/WEBHOOK_RESILIENCE.md
docs/WORKER_RESILIENCE.md
docs/openapi.yaml
docs/tool-choices.md
go.mod
go.sum
internal/app/app.go
internal/app/health.go
internal/audit/audit.go
internal/auth/handler.go
internal/auth/password.go
internal/auth/password_test.go
internal/auth/repository.go
internal/auth/service.go
internal/auth/tokens.go
internal/auth/tokens_test.go
internal/beneficiary/handler.go
internal/beneficiary/models.go
internal/beneficiary/repository.go
internal/beneficiary/service.go
internal/config/config.go
internal/config/config_test.go
internal/database/db.go
internal/database/retry_test.go
internal/database/sql.go
internal/httpx/httpx.go
internal/kyc/bytid.go
internal/kyc/bytid_test.go
internal/kyc/fingerprint.go
internal/kyc/fingerprint_test.go
internal/kyc/handler.go
internal/kyc/models.go
internal/kyc/models_test.go
internal/kyc/repository.go
internal/kyc/service.go
internal/ledger/accounts.go
internal/ledger/handler.go
internal/ledger/models.go
internal/ledger/reconciliation.go
internal/ledger/repository.go
internal/ledger/service.go
internal/logging/logging.go
internal/middleware/auth.go
internal/middleware/clientip_test.go
internal/middleware/dbratelimit.go
internal/middleware/http.go
internal/middleware/idempotency.go
internal/middleware/logging.go
internal/middleware/ratelimit.go
internal/middleware/ratelimit_test.go
internal/money/money.go
internal/money/money_test.go
internal/notification/models.go
internal/notification/repository.go
internal/notification/sender.go
internal/notification/service.go
internal/opsalerts/evaluate.go
internal/opsalerts/http.go
internal/opsalerts/store.go
internal/payment/account.go
internal/payment/admin.go
internal/payment/gateway/errors.go
internal/payment/gateway/gatewaytest/fake.go
internal/payment/gateway/interfaces.go
internal/payment/gateway/models.go
internal/payment/gateway/normalize.go
internal/payment/gateway/registry.go
internal/payment/gateway/registry_test.go
internal/payment/gateway/resilient.go
internal/payment/gateway/resilient_test.go
internal/payment/handler.go
internal/payment/monnify/adapter.go
internal/payment/monnify/adapter_test.go
internal/payment/monnify/client.go
internal/payment/paystack/adapter.go
internal/payment/paystack/adapter_test.go
internal/payment/paystack/client.go
internal/payment/paystack/client_test.go
internal/payment/routing/admin.go
internal/payment/routing/repository.go
internal/payment/routing/routing.go
internal/payment/routing/routing_test.go
internal/payout/admin.go
internal/payout/deposit_reconcile.go
internal/payout/handler.go
internal/payout/models.go
internal/payout/repository.go
internal/payout/reversal.go
internal/payout/routing.go
internal/payout/service.go
internal/resilience/backoff.go
internal/resilience/breaker.go
internal/resilience/health.go
internal/resilience/metrics.go
internal/resilience/pgstore.go
internal/resilience/resilience_test.go
internal/resilience/retry.go
internal/salaryid/activation.go
internal/salaryid/classify.go
internal/salaryid/controls.go
internal/salaryid/detector.go
internal/salaryid/detector_test.go
internal/salaryid/handlers.go
internal/salaryid/models.go
internal/salaryid/payroll_uniqueness_test.go
internal/salaryid/restore.go
internal/salaryid/senderkeys.go
internal/salaryid/senderkeys_test.go
internal/salaryid/service.go
internal/salaryid/service_test.go
internal/scheduler/handler.go
internal/scheduler/models.go
internal/scheduler/models_test.go
internal/scheduler/repository.go
internal/scheduler/service.go
internal/split/engine.go
internal/split/engine_test.go
internal/split/execution.go
internal/split/execution_repository.go
internal/split/handler.go
internal/split/models.go
internal/split/rules.go
internal/split/rules_repository.go
internal/testsupport/postgres.go
internal/user/handler.go
internal/user/models.go
internal/user/repository.go
internal/wallet/handler.go
internal/wallet/models.go
internal/wallet/repository.go
internal/wallet/service.go
internal/webhook/handler.go
internal/webhook/monnify.go
internal/webhook/service.go
internal/worker/admin.go
internal/worker/queue.go
internal/worker/runner.go
migrations/00001_core_schema.sql
migrations/00002_immutability.sql
migrations/00003_kyc_provider_bytid.sql
migrations/00004_payment_intents.sql
migrations/00005_resilience.sql
migrations/00006_multi_provider.sql
migrations/00007_payment_routing.sql
migrations/00008_beneficiary_mapping_provenance.sql
migrations/00009_provider_verification_evidence.sql
migrations/00010_kyc_identity_binding.sql
migrations/00011_phase7_distributed.sql
migrations/00012_operational_alerts.sql
migrations/00013_salary_identification.sql
migrations/00014_notification_dedupe.sql
migrations/00015_suspension_and_reversal_progress.sql
migrations/00016_payroll_source_fingerprint_uniqueness.sql
migrations/embed.go
postman/PaySplit.postman_collection.json
postman/PaySplit.postman_environment.json
render.yaml
scripts/backup-postgres.sh
scripts/restore-postgres.sh
scripts/simulate_paystack_webhook.sh
tests/api_test.go
tests/attribution_test.go
tests/automation_test.go
tests/crash_process_test.go
tests/f1_monnify_collection_test.go
tests/f2_mapping_test.go
tests/f3_regression_test.go
tests/f4_verification_test.go
tests/harness_test.go
tests/integration_test.go
tests/kyc_ownership_audit_test.go
tests/kyc_security_remediation_test.go
tests/login_ipv6_test.go
tests/migrations_test.go
tests/money_test.go
tests/monnify_test.go
tests/openapi_test.go
tests/payment_test.go
tests/phase10c1_test.go
tests/phase10d1_audit_test.go
tests/phase10d_audit_test.go
tests/phase7_test.go
tests/phase8_load_test.go
tests/phase8_process_test.go
tests/phase8_security_test.go
tests/reconciliation_test.go
tests/resilience_gateway_test.go
tests/resilience_test.go
tests/retry_safety_test.go
tests/routing_test.go
tests/salaryid_engine_test.go
tests/salaryid_gate_test.go
tests/salaryid_lifecycle_test.go
tests/salaryid_ops_test.go
tests/startup_test.go
tests/webhook_resilience_test.go
tests/worker_resilience_test.go
```
