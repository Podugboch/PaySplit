# Security Audit Report (Phase 8)

Date: 2026-12-07. Scope: OWASP API Security Top 10 checks against the
running code (isolated test DBs + fakes), plus tool scans. **No secret
values appear in this report.** Manual code checks were limited to
targeted greps/reads listed under Evidence; this is an engineering
audit, not a penetration test by an external firm.

## Tooling results (actual)

| Tool | Command | Result |
|---|---|---|
| govulncheck | `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` | **No vulnerabilities found** |
| gitleaks | `go run github.com/zricethezav/gitleaks/v8@latest detect --source . --no-git` (JSON report summarized by rule/file/line only) | **8 findings, all in the local `.env`** (gitignored, untracked — verified with `git check-ignore` / `git ls-files`); **0 findings in the repository tree** |
| staticcheck | `~/go/bin/staticcheck ./...` | After Phase 8 dead-code removal: 4 low findings remain (S1016 style at `internal/kyc/bytid.go:396`; 3 unused helpers in `tests/harness_test.go`). No correctness/security findings |
| go vet | `go vet ./...` | PASS |

## OWASP API checks

| Risk | Verdict | Evidence |
|---|---|---|
| API1 Broken object-level authorization | PASS | Owner-scoped queries; `TestPhase8Security_BOLAWallet`: cross-user wallet GET + transactions → **404** (existence not leaked). Per-resource ownership suites in `tests/` |
| API2 Broken authentication | PASS | Bcrypt passwords, JWT access TTL, rotating single-use refresh + replay rejection, password-reset revokes sessions (`TestAuthPasswordResetRevokesSessions`), strict account-state checks. Distributed (PG) rate limiting on auth + authenticated routes |
| API3 Broken object property-level authorization / excessive data exposure | PASS | `TestPhase8Security_NoSensitiveDataInProfile`: profile JSON contains no `password_hash`/password. Strict request decoding (`DisallowUnknownFields` behavior observed) blocks mass assignment — see below |
| API4 Unrestricted resource consumption | PASS (with note) | Global `LimitBody` 1 MiB + per-request caps, bounded pagination (`ParsePagination` clamps), DB rate limiter (fixed window; ~2× boundary burst documented in Phase 7), worker job timeouts, DB statement timeouts. Load test: reads sustain ~900 rps locally; login is bcrypt-CPU-bound (see PERFORMANCE report) |
| API5 Broken function-level authorization | PASS | Admin routes grouped behind `RequireRole("admin")`; `TestPhase8Security_MassAssignmentRole`: smuggled `role=admin` at register is **rejected (400, strict decoding)** and at `PATCH /v1/users/me` never elevates (stays `user`, `/v1/admin/health` → **403**) |
| API6 Business-flow abuse | PASS | Idempotency keys on execute/retry/provisioning (`TestManualExecutionIdempotency`, `TestPayoutRetryWithIdempotency`, `TestVirtualAccountProvisioningAndIdempotency`); duplicate beneficiary create → 409 under concurrency (1/20 accepted) |
| API7 SSRF | PASS | Server never fetches user-supplied URLs. Liveness `redirect_url` validated by `isSafeRedirectURL` (`internal/kyc/service.go:972`): https only, or http to localhost — `TestPhase8Security_SSRFRedirectRejected` (169.254.169.254 → 400/422) |
| API8 Security misconfiguration | PASS | CORS allow-list only (`internal/middleware/http.go:13`): disallowed origins never echoed — `TestPhase8Security_CORSRejectsEvilOrigin`; credentials flag set only for allow-listed origins, never `*`. Security headers: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. Production config requires https `BASE_URL` + strong secrets (Phase 7) |
| API9 Improper inventory management | PASS | `TestOpenAPIMatchesRouter` ties OpenAPI paths to the live chi router; admin surface is grouped and role-gated, not hidden-by-obscurity |
| API10 Unsafe consumption of APIs | PASS | Provider responses are normalized through gateway contracts; unrecognized outcomes default to ambiguous/processing (fail closed); webhook signatures constant-time verified with replay windows; provider message text never drives money decisions (F3) |
| SQL injection | PASS | No `fmt.Sprintf`-built SQL found in non-test code (grep clean); parameterized queries throughout. `TestPhase8Security_SQLInjectionSpotChecks`: `' OR '1'='1` login → 401; injection-shaped beneficiary id → 400/404, never 500 |
| Secret exposure / sensitive logs | PASS | Gitleaks 0 findings in repo tree (above). Logs carry IDs/references, not credentials; profile responses omit hashes (test above). `.env` is gitignored + untracked; checkpoint copies are 0600 outside the repo |
| Webhook forgery | PASS | Paystack/Bytid HMAC + Monnify signature handling; bad-signature suite (`TestPaystackWebhookRejectsBadSignature`); **sandbox unsigned Monnify deliveries are a known acceptance gap**, not a code path enabled in production config |
| Financial race conditions | PASS | Row locks, atomic claims/single-use sessions, lease fencing; concurrent suites: duplicate BVN binding exactly-1-wins, concurrent retries debit+submit once, two workers credit once. Race-detector runs PASS (COMPREHENSIVE_TEST_REPORT) |

## Findings by severity

- **Critical:** none.
- **High:** none.
- **Medium:** none in product code. (One medium test-authoring defect
  in the new Phase 8 process test — undefined helper — fixed; see
  COMPREHENSIVE_TEST_REPORT defect #1.)
- **Low:** dead code removed (3 items); remaining staticcheck style /
  test-harness unused helpers documented, no security impact.
- **Informational:** local `.env` necessarily contains real sandbox
  credentials and triggers gitleaks locally; it is gitignored,
  untracked, and never printed. CI runs gitleaks on a fresh checkout
  (no `.env` present) plus the repo `.gitleaks.toml`.

## Residual risks (not code defects found here)

1. Bytid production biometric/liveness strength is provider-dependent
   and unproven by sandbox evidence.
2. Monnify MFA/disbursement acceptance is externally blocked; until
   approval, Monnify routing eligibility correctly stays off.
3. Free-tier deployment limits (single PG, sleeping processes) remain
   availability risks documented in Phase 7.
4. No external penetration test has been performed; this audit is
   code + automated-test based.
