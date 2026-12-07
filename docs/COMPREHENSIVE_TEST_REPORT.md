# Comprehensive Test Report (Phase 8)

Date: 2026-12-07. Baseline checkpoint:
`~/paysplit-checkpoints/phase8-20261206/` (protected tarball, SHA-256
recorded, restoration verified byte-identical incl. `.env`, mode
0700/0600). All destructive tests used isolated embedded PostgreSQL and
fake provider HTTP servers; **nothing touched the development database
or a real provider in Phase 8**.

## Commands executed and actual results

| Command | Result |
|---|---|
| Baseline `go test ./... -count=1` (pre-Phase-8 code) | PASS (2m13s wall) |
| `gofmt -l .` (final) | clean (no files listed) |
| `go vet ./...` | PASS |
| `go build ./...` | PASS |
| Final `go test ./... -count=1` | **PASS** — all packages; `tests` integration 125.3s, wall 2m09s |
| `go test -race ./internal/kyc/ ./internal/auth/ ./internal/payment/... ./internal/resilience/ ./internal/middleware/` | PASS (all listed packages) |
| `go test -race ./tests/ -run 'TestPhase7\|TestKYC\|TestPhase8Security'` | PASS (128.1s) |
| `PAYSplit_PROCESS_CRASH_TEST=1 go test ./tests/ -run 'TestProcessCrashRecovery\|TestPhase8APIProcessKillRestart\|TestPhase8DatabaseProcessInterruption'` | **PASS** — crash 74.19s, API kill 11.10s, DB kill 10.85s |
| `PAYSplit_LOAD_TEST=1 go test ./tests/ -run TestPhase8Load -v` | PASS (×3 runs, consistent) — see PERFORMANCE_TEST_REPORT |
| `go test ./tests/ -run TestOpenAPI -v` | PASS (`TestOpenAPIMatchesRouter`) |
| `govulncheck ./...` (via `go run`) | **No vulnerabilities found** |
| `gitleaks detect --source . --no-git` | 8 findings, **all in local gitignored `.env`; 0 in the repo tree** |
| `staticcheck ./...` | 4 low findings remain (1 style in `internal/kyc/bytid.go:396`, 3 unused test-harness helpers) — see SECURITY_AUDIT_REPORT |
| YAML/JSON validation (`.github/workflows/ci.yml`, `render.yaml`, `docker-compose.yml`, `docs/openapi.yaml`, Postman) | Parse OK: OpenAPI 3.1.0, 66 paths; Postman 76 requests |

## Test inventory

- **260 `func Test…` declarations** counted by grep (139 in `tests/`,
  121 in `internal/…`), plus subtests. This counts test functions, not
  executed sub-cases; the full-suite PASS above is the acceptance datum.
- New in Phase 8: `tests/phase8_security_test.go` (6 tests),
  `tests/phase8_process_test.go` (2 gated process tests),
  `tests/phase8_load_test.go` (1 gated load test).

## Coverage by area (all within the passing final run)

- **Auth/accounts**: register/login/refresh rotation+replay/password
  reset revocation, email verification flow (mock sender), profile,
  admin gating, distributed DB rate limiting.
- **KYC**: BVN/NIN, demographic matching (incl. omitted-record fail
  closed), HMAC fingerprint uniqueness + concurrent-claim race,
  liveness claim/replay/substitution/expiry, face-match, tier ceilings
  and ownership gates, simulate guard. (`docs/KYC_SECURITY_TEST_REPORT.md`
  remains the detailed KYC record; sandbox evidence preserved, not re-run.)
- **Wallet/ledger**: see FINANCIAL_INTEGRITY_TEST_REPORT.md.
- **Beneficiaries**: CRUD, ownership, validation, provider mappings
  (F2), duplicate 409 under concurrency (Phase 8 load probe).
- **Salary lifecycle**: provisioning (fake + 1 real Monnify sandbox acct
  from prior phase), deposit verify+credit, duplicate deposit,
  fixed/percentage/combined/savings splits, rounding conservation,
  concurrent distribution, partial-failure recovery.
- **Providers**: Paystack + Monnify adapters (unit + fake integration),
  webhook HMAC/dedupe/forgery, timeout/unknown/reversed/contradictory
  outcomes, reconciliation discovery.
- **Routing/failover**: F3 regression suite (pre-submission-only
  failover, MFA-pending stays processing, reversed never fails over,
  contradictory evidence blocks), funding freshness/reservation,
  evidence-gated verification (F4), cross-provider idempotency.
- **Infrastructure**: Phase 7 suite (shared breakers, DB rate limiter,
  scheduler claims, lease fencing, two-worker exactly-once, ops alerts,
  admin health, isolated backup restore, retry discipline) plus the
  Phase 8 real-process tests.
- **Security (new)**: `TestPhase8Security_BOLAWallet`,
  `_MassAssignmentRole`, `_SQLInjectionSpotChecks`,
  `_SSRFRedirectRejected`, `_CORSRejectsEvilOrigin`,
  `_NoSensitiveDataInProfile` — all PASS.

## Defects found in Phase 8 and disposition

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | Medium (test-only) | `phase8_process_test.go` referenced undefined `startEmbeddedPG` | Fixed to reuse `testsupport.StartPostgresProcess` (same helper as crash harness); process tests then PASS |
| 2 | Low (test expectation) | Mass-assignment register probe expected 201; strict JSON decoding actually rejects unknown `role` field with 400 | Test corrected to accept 400-reject **or** 201-with-`role=user`; verified role stays `user` and admin endpoints 403. Product behavior is *stronger* than assumed — no product defect |
| 3 | Low | `pool.Stat` API misuse + wrong-pool stats in load test | Corrected to pgx v5 Stat API and the app pool (`h.app.DB.Pool`); re-ran ×3 consistently |
| 4 | Low | Dead code: unused `outcomeAllowsFailover` (`internal/payout/routing.go`), unused `errTooManyProbes` (`internal/resilience/breaker.go`), unused private fields in gatewaytest fake | **Removed**; vet/build/full suite re-verified PASS; staticcheck production dead-code findings cleared |
| 5 | Low (open) | `staticcheck` S1016 style note in `internal/kyc/bytid.go:396`; 3 unused helpers in `tests/harness_test.go` | Left, documented. No behavior impact; churn risk > value in this phase |

No Critical or High defects were found. No tests were removed or
weakened to obtain green results; the only test changes assert the
product's actual (stricter) behavior noted in #2.

## Not executed / limits

- No new real provider calls (Bytid/Monnify/Paystack sandbox) in
  Phase 8 — prior sandbox evidence is preserved and cited, per
  restrictions (no additional provisioning, approval-gated email).
- Real `pg_dump`/`psql` restore test not possible on this host
  (tools absent, no sudo) — see KNOWN_ISSUES_AND_BLOCKERS.
- CI workflow (`.github/workflows/ci.yml`) not executed (no push
  permitted); its steps mirror the commands run locally above.
