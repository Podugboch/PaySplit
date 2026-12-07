# Infrastructure Failure Test Report (Phase 7)

Date: 2026-12-06 · All destructive tests ran against isolated embedded
PostgreSQL instances and fake provider HTTP servers. **No test touched
the development database or a real provider.** "Actual" below means real
OS processes / real PostgreSQL; "simulated" means in-process fakes.

## Results

| Scenario | Type | Evidence | Result |
|---|---|---|---|
| Worker SIGKILL mid-transfer + at job claim, restart recovery | **Actual processes** (`TestProcessCrashRecovery`: real api/worker binaries, SIGKILL, restart, exactly one provider submission per payout, ledger balanced) | Re-run this phase: PASS (81s) | PASS |
| API termination/restart | Actual process lifecycle in the crash harness (api subprocess started/stopped per scenario); API is stateless (DB-backed sessions/state) | Same harness | PASS (restart recovery via DB state; no API-specific kill scenario — noted gap) |
| Worker lease expiration + fencing | Simulated time travel on isolated DB (`TestPhase7WorkerLeaseExpiryFencing`): claim → expire lease → reclaim → stale owner's Complete rejected, current owner's accepted | PASS | PASS |
| Multiple concurrent workers | Two `worker.Runner` instances racing on one DB (`TestPhase7TwoWorkersProcessDepositOnce`): deposit processed and split credited exactly once, ledger balanced | PASS | PASS |
| Duplicate scheduler execution | Two `scheduler.Service` instances racing `RunDue` (`TestPhase7ConcurrentSchedulerClaimsOnce`): exactly one claim/enqueue (row-lock claim was pre-existing; now test-locked) | PASS | PASS |
| Database connection interruption | Pool health checks + statement timeouts exist; no live connection-kill test against the dev DB (would be destructive). Simulated at unit level via `RetryOperation` conflict injection | PARTIAL (see limits) | — |
| DB serialization/deadlock retry | `TestRetryOperationRetriesSerializationConflicts` (unit, fake conflict errors): retries 40001/40P01, never retries other errors, honours ctx | PASS | PASS |
| Provider timeout / lost response | Existing Phase 1–6 suites (dropped-response ambiguity, timeouts stay unknown, no failover) — unchanged this phase | PASS (full suite) | PASS |
| Provider circuit-breaker recovery (shared) | `TestPhase7SharedCircuitBreaker`: failures on instance A open the circuit for B; exactly one half-open probe wins; B's success closes for A | PASS | PASS |
| Duplicate webhook delivery | Existing suites (Paystack + Monnify duplicate delivery credited/settled once) | PASS (full suite) | PASS |
| Restart during reconciliation / unresolved intents | Existing crash + resume tests (`TestRoutingCrashAfterSubmissionNeverResubmits`, `TestRoutingResumeAfterPreSubmissionRejectionFailsOver`, process crash scenarios) | PASS | PASS |
| Backup restoration + ledger consistency | `TestPhase7BackupRestoreIsolated`: migrate → seed sentinel → logical dump → restore into a second isolated DB → sentinel + goose version verified. Uses real `pg_dump`/`psql` when present; the embedded bundle ships server binaries only, so the test fell back to a Go-generated logical SQL dump (clearly logged) | PASS (fallback path exercised; pg_dump path untested here) | PASS with noted limit |
| Distributed rate limiting | `TestPhase7DBRateLimiterSharedAcrossInstances`: two limiter instances share one counter (combined allows == burst) | PASS | PASS |
| Ops alerts dedupe/evaluate | `TestPhase7OpsAlertsDedupeAndEvaluate`: dedupe by (kind,entity), occurrence counting, db_down fire + auto-resolve, critical-discrepancy fire/clear | PASS | PASS |
| Admin health surface | `TestPhase7AdminHealthEndpoint`: 403 non-admin; admin payload has database/queue/providers/intents/webhooks/reconciliation/discrepancies/funding sections | PASS | PASS |

## Full-suite results (this phase, final run)

- `gofmt -l .` clean · `go vet ./...` clean · `go build ./...` OK
- `go test ./... -count=1` **PASS** (all packages; integration ~109s)
- Race: `internal/kyc|payment|auth|middleware|resilience` + KYC/Phase7
  integration subsets **PASS**; process crash test **PASS** (81s)
- Migration rollback/reapply (through 00012) PASS within the suite.

## Honest gaps

- No live database-kill test (would require a disposable external PG;
  the embedded instance is stopped cleanly by the harness instead).
- No API-process SIGKILL scenario distinct from the worker scenarios in
  the crash harness (API state is DB-backed; restart safety follows from
  the same durable-state arguments, but a dedicated API-kill test is not
  claimed).
- Backup test exercised the Go logical-dump fallback, not `pg_dump`
  itself, because the embedded bundle lacks client tools; ops scripts
  use real `pg_dump`/`psql` where installed (see BACKUP_AND_RESTORE_GUIDE).
- Alert *delivery* to an external webhook was not exercised against a
  real receiver (store/dedupe/evaluate logic is tested; dispatch is
  best-effort HTTP with error logging).
