# Repository Publication Plan

Date: 2026-12-07. **Plan only — no Git mutations were executed and
nothing has been published.** Owner preference honored throughout:
**one file per branch, one file per commit, one file per pull request.**

## Current state (read-only facts, 2026-12-07)

- Current branch: `feat/paysplit-backend` (upstream `origin/feat/paysplit-backend` is **gone**)
- Committed history: **112 commits** on this lineage; `main` exists locally/remotely
- Working tree: **38 modified tracked files + 134 untracked files** (the bulk of V2, uncommitted by phase instruction)
- Local-only backup branches: `backup/paysplit-full-20261205`,
  `backup/paysplit-pre-v2-20261206` (never push these without separate review)
- `.env`: **untracked** (`git ls-files .env` empty; `git log --all -- .env` = 0 commits)
- Preliminary history secret scan (2026-12-07, read-only):
  `gitleaks detect --log-opts="--all"` → **112 commits scanned, no leaks found**.
  This covers only *committed* history; the audit **must be re-run after
  the new commits below exist** before any push (blocker B10 stands).

Manifest generation (run at execution time; do not hand-edit):

```sh
{ git diff --name-only; git ls-files --others --exclude-standard; } | sort -u > /tmp/paysplit-manifest.txt
wc -l /tmp/paysplit-manifest.txt
```

## Conventions

- **Branch (one file):** `p9/<tier>-<slug>` — e.g. `p9/t1-00011-phase7-distributed`,
  `p9/t3-kyc-fingerprint`, `p9/docs-architecture`. One branch = one file
  = one tip commit, always branched from the integration branch tip.
- **Commit (one file):** Conventional Commits, single commit per branch:
  `feat(kyc): add versioned HMAC identity fingerprints` /
  `docs(arch): consolidate architecture and diagrams` /
  `test(security): add Phase 8 BOLA and mass-assignment checks` /
  `chore(ci): add GitHub Actions workflow`. Body states dependency PRs.
- **PR (one file):** base = integration branch `feat/paysplit-backend`
  (see sequencing note). Title mirrors the commit. Description template:

  ```md
  ## One-file change
  File: `<path>` · Tier: `<T#>` · Depends on: <#… or none>
  ## Why
  <2–4 sentences>
  ## Evidence
  - Tests: `<exact command>` → <result>
  - Docs: <link>
  ## Risk / rollback
  Revert this PR alone; no other file touched.
  ## Secrets check
  - [ ] gitleaks clean on this diff · [ ] no credentials/tokens/examples
  ```

- **Merge:** squash-merge (preserves exactly one commit per file) or
  rebase-and-merge; **no merge commits**, no multi-file squashes.

## Dependency-aware ordering

Code only compiles when dependent files land together, so sequence is
leaf → root and PRs target the **integration branch**; the integration
branch is expected to be non-green *inside* a tier and green at tier
boundaries (verified before the next tier opens). Publishing one-file
PRs directly to `main` in this order would leave `main` red between
tiers — not recommended. The final integration → `main` step is the
single deliberate exception and needs explicit owner sign-off
(alternatively, replay the same one-file sequence directly on `main`
accepting red intermediates — owner choice, recorded in the PR).

| Tier | Contents (one file per PR, in order) | Why this order |
|---|---|---|
| T0 | `.gitleaks.toml`, `.github/workflows/ci.yml`, `.env.example`, `scripts/*` (bash-syntax-checked) | Independent; CI must exist before later PRs rely on it |
| T1 | `migrations/00001…00012` (strict numeric order), `migrations/embed.go` last | Schema is the root dependency; each migration alone is additive and test-safe |
| T2 | Leaf utilities: `internal/money/*`, `internal/config/*`, `internal/database/*`, `internal/httpx/*`, `internal/logging/*` | No upward dependencies |
| T3 | Domain cores: `internal/ledger/*`, `internal/user/*`, `internal/auth/*`, `internal/wallet/*`, `internal/kyc/*` (incl. `fingerprint.go`), `internal/beneficiary/*`, `internal/split/*`, `internal/scheduler/*` | Depend on T1+T2 only |
| T4 | Providers: `internal/payment/paystack/*`, `internal/payment/monnify/*`, `internal/payment/gateway/*`, `internal/payment/routing/*`, `internal/payment/{admin,account,handler}.go` | Depend on T3 models |
| T5 | Orchestration: `internal/resilience/*`, `internal/opsalerts/*`, `internal/payout/*`, `internal/webhook/*`, `internal/worker/*`, `internal/audit/*`, `internal/notification/*`, `internal/middleware/*` | Depend on T3+T4 |
| T6 | Wiring/entrypoints: `internal/app/*`, `cmd/api`, `cmd/worker`, `cmd/payout-audit` | Build goes green at end of T6 |
| T7 | Tests: `internal/**/*_test.go`, then `tests/*` (harness first, then suites by phase) | Tests prove tiers; compile green at T6 |
| T8 | Docs & assets: `docs/*` (one per PR), `README.md`, `docs/openapi.yaml`, `postman/*`, `Dockerfile`, `docker-compose.yml`, `render.yaml`, `Makefile` | No build impact; can interleave earlier if owner prefers |

Within a tier, order by the manifest's import reality (e.g. `models.go`
before `service.go` before `handler.go`); if a file needs a not-yet-landed
sibling to compile, swap only within the tier and note it in the PR body.

## Merge sequencing

1. **Preflight (no mutations yet):** fresh tarball checkpoint outside the
   repo; `git status` snapshot; re-run working-tree gitleaks
   (`detect --no-git --report-format json`) and confirm 0 findings
   outside `.env`; confirm `.env` untracked.
2. **Freeze:** create the integration branch from current
   `feat/paysplit-backend` tip; all one-file branches fork from it.
3. **Per-file loop (T0→T8):** branch → add exactly that file's final
   content → single conventional commit → secret-scan the diff →
   push branch → open PR (template above) → CI green (fmt/vet/build/
   tests/gitleaks/govulncheck) → squash-merge → delete branch.
4. **Tier gates:** at each tier boundary run
   `gofmt -l . && go vet ./... && go build ./... && go test ./... -count=1`
   on the integration branch; do not open the next tier on red.
5. **History audit (mandatory before any push to a public remote):**
   `gitleaks detect --log-opts="--all"` over the *new* history +
   `git log --all --oneline -- .env` must be empty +
   `git ls-files | grep -x .env` must be empty +
   scan for large binaries (`git ls-files` sizes) and backup branches
   excluded from push refspecs.
6. **Publish:** owner explicitly approves → push integration branch →
   final PR to `main` (or replay sequence, per owner choice in §ordering)
   → enable branch protection (CI required, no direct pushes) →
   **delete/never-push local backup branches** unless separately audited.

## Secret scanning gates

- Per PR: CI gitleaks (config `.gitleaks.toml`) + govulncheck; local
  pre-push `gitleaks detect --no-git` on the tree.
- Pre-publication: full-history `--all` audit (step 5 above). Preliminary
  result on today's committed history: **clean (112 commits)** — the
  re-run after new commits is the gate that counts.
- Examples hygiene: any `sk_…`, `uvk_…`, token, or password-shaped string
  in a diff blocks merge until replaced by a placeholder (Phase 9 already
  scrubbed OpenAPI/Postman/README examples; tests contain inert fixtures).

## Recovery procedures

- **Bad file/PR:** `git revert` the single squash commit (one-file
  revert is surgical by design); or close the PR pre-merge — nothing else
  is affected.
- **Integration branch corruption:** reset to the last green tier-boundary
  commit (record its SHA in each tier-gate PR), re-run the failed file's
  PR. External tarball checkpoints (`~/paysplit-checkpoints/phase9-20261207/`)
  restore the full tree if Git state itself is in doubt.
- **Accidental secret committed (stop-the-line):** do **not** push;
  rotate the credential immediately (assume compromise), remove the
  commit from the branch, re-run the history audit. If already pushed:
  rotate first, then history purge (`git filter-repo`) + force-push
  coordination with all cloners — owner-executed, never unilateral.
- **Lock/conflict:** one-file PRs conflict only with same-file work;
  rebase the single commit onto the integration tip and re-run CI.

## Explicit non-actions in this plan's scope

No branch creation, commits, pushes, PRs, or publications were performed
in Phase 9. Blockers B10 (full history audit at publication),
B12 (GitHub Actions execution), B13 (repository publication), and the
public-deployment item remain **pending** until the owner executes this
plan (see `ASSESSMENT_SUBMISSION_CHECKLIST.md`).
