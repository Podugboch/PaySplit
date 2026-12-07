# Phase 6 Test Report — Intelligent Payment Routing & Safe Automatic Failover

Date: 2026-12-06 · Branch: `feat/paysplit-backend` (uncommitted, individual-file PR workflow preserved)

## Classification

**Implementation-complete and mock-tested, with real sandbox verification
pending** — identical classification discipline to Phase 5. (Remediation
update 2026-12-06: Monnify sandbox credentials are now configured and
read-only capabilities verified — auth, bank list, wallet balance — but
no disbursement has ever been attempted; disbursement approval is pending
and controlled failover/failback remain sandbox-blocked. **Post-submission
automatic failover has been DISABLED** (F3): only proven pre-submission
rejections may reroute automatically. Provider verification is now
evidence-based (F4). See docs/PHASE_5_6_REMEDIATION_REPORT.md.)

## Checkpoint (Phase 5 baseline)

- Complete checkpoint at `/tmp/opencode/paysplit-phase6-checkpoint/phase5.tar.gz`
  (sha256 `33cdfed5deb91e2081cfe86b31ee03f530dbdf60a43cbe4c67ffd1db74efcb0d`…,
  206 files), restored to a scratch directory and verified
  byte-identical (`diff -qr` clean) before any file was modified.
- Existing `.env` preserved untouched (backed up alongside the checkpoint).
- Baseline `go test ./...` passed before changes.

## Commands run (actual results)

| Command | Result |
|---|---|
| `gofmt -l cmd internal tests` | clean (no files listed) |
| `go vet ./...` | clean |
| `go build ./...` | clean |
| `go test ./... -count=1` | **PASS** — all packages, including `tests` (93.9s) and `internal/payment/routing` |
| `go test -race ./internal/payment/routing/ ./internal/payment/gateway/ ./internal/resilience/` | PASS |
| `go test -race ./tests/ -run 'TestRouting|TestConcurrentProcessPayoutSubmitsOnce|TestConcurrentDepositProcessing|TestPayoutRetry'` | PASS |

Every Phase 1–5 regression test in `./tests` and `internal/...` was
re-run by `go test ./...` after the changes. Migration rollback/reapply
(`TestMigrationsRollbackAndReapply`, goose Down to 0 then Up) passes with
migration `00007` included.

## New tests (mocked — not real sandbox tests)

Unit (`internal/payment/routing/routing_test.go`, race-tested):

- Primary healthy selected; primary circuit-open pre-submission reroute.
- Every secondary gate: disabled, transfer-disabled, admin-disabled,
  unverified, unconfigured, unregistered, health unavailable/unknown,
  circuit open, missing capability, funding unknown/stale/insufficient,
  amount range, authorization required.
- Unsupported currency; unsupported bank (known set) and unverified bank
  (no mapping — no invented Monnify bank list).
- Both providers unavailable → no selection.
- Failover policy matrix: timeout/ambiguous/unavailable/processing/MFA/
  success/reversed/contradictory/unknown all denied; pre-submission and
  authoritative terminal failures allowed.
- Terminal-failure failover + max-attempts cap; existing submitted
  attempts never moved (`existing_attempt_owned`).
- Primary unknown funding allowed, secondary unknown funding blocked;
  fee+buffer+reserved funding math.
- Beneficiary modes: Paystack recipient code never sent to Monnify;
  cross-provider recipient rejected.
- Failback hysteresis with injected clock (deferred until stable period
  of continuous healthy observations, then new intents return).
- Concurrent `Evaluate` determinism + concurrent funding allocation
  (funding covers exactly 3 of 16 racers; duplicate intent reservation
  refused).
- Sandbox-only gate; decisions contain no account data.

Integration (`tests/routing_test.go`, embedded PostgreSQL + fake
Paystack/Monnify HTTP servers):

| Test | Proves |
|---|---|
| `TestRoutingDisabledByDefaultNeverFailsOver` | Default config: terminal Paystack failure → payout failed, funds released, Monnify calls = 0, single attempt, ledger balanced. |
| `TestRoutingTerminalFailureFailsOverToMonnify` | Authoritative terminal failure → Monnify attempt 2 succeeds; explicit destination only (no recipient code in payload); attempt history `[paystack, monnify]`; exactly 1 settlement; reservations consumed/released correctly; routing decisions persisted; ledger balanced. |
| `TestRoutingAmbiguousOutcomeNeverFailsOver` | Dropped success response + failed verification → intent `unknown`, funds reserved, Monnify calls = 0; reconciliation via Paystack only, no resubmission. |
| `TestRoutingSecondaryGatesBlockFailover` (5 subtests) | Unverified / transfer-disabled / unknown funding / insufficient funding / no bank mapping → Monnify calls = 0, payout failed with funds released, `no_provider` decision recorded. |
| `TestRoutingConcurrentWorkersSubmitOnce` | 4 racing workers → exactly 1 provider submission total, 1 settlement. |
| `TestRoutingConcurrentFundingAllocation` | 2 concurrent failovers, funding for one → exactly 1 Monnify call, one success + one failed, 1 consumed reservation. |
| `TestRoutingLateSuccessWebhookAfterFailover` | Late + duplicate Paystack success webhooks for superseded attempt → still 1 settlement, critical discrepancy recorded. |
| `TestRoutingPrimaryCircuitOpenPreSubmission` | Breaker opens after payout A; payout B reroutes pre-submission (1 Monnify attempt, 0 new Paystack calls). |
| `TestRoutingCrashAfterSubmissionNeverResubmits` | Persisted submitted attempt, provider has no record → verification only, 0 submissions, 0 failover, funds reserved. |
| `TestRoutingResumeMidFailoverAfterRestart` | Crash mid-failover state → fresh `ProcessPayout` resumes to Monnify; Paystack never re-called; settled once. |
| `TestRoutingAdminEndpoints` | Non-admin 403; admin status/failovers/unresolved 200; disable recorded and reflected; enable does not bypass other gates. |

Existing regression coverage relied on (all passing): concurrent deposit
processing, concurrent payout retries/idempotency-key races, duplicate
webhooks, out-of-order transfer webhooks, circuit-breaker/retry suites,
provider contract suites, migration rollback/reapply, ledger balance
assertions (`requireLedgerBalanced`) in every routing integration test.

### Scenario mapping against the Phase 6 brief (§14)

Covered end-to-end or by unit classification as noted in each test:
primary healthy · primary unavailable/circuit-open pre-submission ·
secondary healthy+funded · secondary disabled/unverified/insufficient/
unknown-funded · unsupported bank · unsupported currency (unit) · both
unavailable (unit) · primary recovery + controlled failback (unit,
injected clock) · confirmed terminal failure · timeout/lost response
after submission · unknown outcome · pending MFA authorization
(unit classification `awaiting_authorization`, always denied; Monnify
adapter maps `PENDING_AUTHORIZATION`→processing) · late success webhook ·
duplicate webhook · concurrent workers · concurrent funding ·
same-idempotency-key concurrency (Phase 4 tests) · crash before/after
submission (persisted-state simulation) · routing persistence ·
restart mid-failover (persisted-state simulation, not a literal process
kill) · ledger consistency after every scenario.

No tested scenario produced duplicate financial execution: provider call
counts, single ledger settlement and wallet balances are asserted.

## Real sandbox verification still outstanding (blockers)

1. **Monnify sandbox credentials** (Phase 5 blocker, unchanged): no real
   disbursement, MFA behaviour, terminal-status semantics, webhook
   signature or balance observation has been verified against Monnify.
2. Real Monnify funding observation (dashboard/snapshot cadence) and
   documented fee schedule for the funding gate.
3. Real beneficiary bank mapping procedure through Monnify account
   validation per beneficiary (bank listing remains unverified upstream).
4. Paystack balance/funding source if primary funding gating beyond
   "known snapshot" is ever desired (currently unknown-by-design).
5. Literal process-kill restart test (covered here by persisted-state
   simulation of the identical DB states).

Phase 5 remains **implementation-complete and mock-tested, with real
sandbox verification pending**. Phase 6 changes nothing about that
classification for Monnify's real-money path.

## Remediation addendum — 2026-12-06 (F3/F4 + §6 wiring)

- **F3:** `FailoverAllowed` now denies every post-submission outcome
  (including terminal failures); only proven pre-submission rejections
  reroute automatically. Monnify envelope failures classify by documented
  responseCode (D04/D06 authoritative; everything else ambiguous);
  Paystack HTTP-200 `status:false` is ambiguous. The substring heuristic
  (`messageLooksAmbiguous`) was removed. Tests asserting the old
  terminal-failover behaviour were rewritten to the new policy
  (`TestRoutingTerminalFailureNeverFailsOver`, `tests/f3_regression_test.go`).
- **F4:** `Descriptor.Verified` derives from immutable scoped evidence
  (`provider_verification_evidence`, migration 00009); the admin verify
  endpoint requires evidence fields and rejects boolean-only requests.
- **MFA:** Monnify descriptors carry `RequiresAuthorization=true` with
  satisfaction from `MONNIFY_MFA_ENABLED` (default true = ineligible for
  unattended payouts). **Funding freshness:** known-but-stale snapshots
  now block the primary as well as secondaries.
- Commands re-run after remediation: `gofmt -l .` clean, `go vet ./...`
  clean, `go build ./...` OK, `go test ./... -count=1` PASS,
  `-race` on payment/resilience/routing subsets PASS,
  `TestProcessCrashRecovery` (real SIGKILL process test) PASS.
  Detail: docs/PHASE_5_6_REMEDIATION_REPORT.md.

