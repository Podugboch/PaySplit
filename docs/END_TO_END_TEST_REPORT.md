# End-to-End Test Report (Phase 8)

Date: 2026-12-07. "End-to-end" here means the full HTTP → service →
PostgreSQL → worker job → (fake) provider path inside the test
harnesses, plus the real-binary process tests. Real-provider sandbox
journeys are listed separately and were **not** re-run in Phase 8.

## Journeys verified end-to-end (automated, final full-suite PASS)

| # | Journey | Evidence |
|---|---|---|
| 1 | Register → email-verify (mock sender) → KYC BVN (demographic match) → liveness session → simulate (sandbox/test only) → face-match → Tier 3 → provision Paystack collection account | `TestKYCFlowAndWebhook`, `TestKYCBytidFaceMatch`, KYC security suites (fake Bytid) |
| 2 | Deposit webhook (signed) → authoritative verification → dedicated-account attribution → wallet credit → salary deposit record | `tests/money_test.go` deposit suites, webhook suites (fake Paystack) |
| 3 | Split rules (fixed/percentage/savings) → preview → execute → beneficiary payouts created → worker submits transfers → settlement postings | `TestSplitExecutionEndToEnd`, split suites (fake providers) |
| 4 | Duplicate deposit webhook (×2 deliveries, concurrent processing) → credited exactly once | `TestDuplicateSalaryWebhook`, `TestConcurrentDepositProcessing` |
| 5 | Payout failure → retry (idempotent) → success; concurrent retries → single debit/submit | `TestPayoutFailureRecoveryAndRetry`, `TestPayoutRetryWithIdempotency`, `TestConcurrentPayoutRetriesReserveOnce`, `TestConcurrentRetriesDebitAndSubmitOnce` |
| 6 | Beneficiary CRUD + resolve + provider mapping → used by payouts | `TestBeneficiaryLifecycleAndOwnership`, F2 suites (fake Paystack/Monnify) |
| 7 | Schedules → scheduler claim → scheduled execution (single execution under concurrent schedulers) | scheduler suites, `TestPhase7ConcurrentSchedulerClaimsOnce` |
| 8 | Missed-deposit discovery reconciliation lists/verifies provider transactions → credits only properly attributed transfers | reconciliation suites |
| 9 | Routing: primary failure at pre-submission → evidence-gated failover once; post-submission/ambiguous/MFA-pending → **no** second submission; late/contradictory evidence handled | `tests/f3_regression_test.go`, `tests/routing_test.go` (submission counts asserted) |
| 10 | Worker SIGKILL mid-transfer and at claim → restart → verify-not-resubmit → exactly one settlement, ledger balanced | `TestProcessCrashRecovery` (real binaries, **PASS 74.19s** final run) |
| 11 | API SIGKILL → restart → old token + fresh login work, account unchanged | `TestPhase8APIProcessKillRestart` (**PASS**) |
| 12 | PostgreSQL SIGKILL → restart on same data dir → sentinel data + migration version intact | `TestPhase8DatabaseProcessInterruption` (**PASS**) |
| 13 | Auth security journey: register with smuggled `role=admin` rejected, profile PATCH cannot elevate, admin health 403 for non-admin / 200-shaped for admin | `TestPhase8Security_MassAssignmentRole`, `TestPhase7AdminHealthEndpoint` |
| 14 | Ops journey: condition fires → durable deduplicated alert → admin list/resolve; health snapshot reflects DB/queue/providers | `TestPhase7OpsAlertsDedupeAndEvaluate`, `TestPhase7AdminHealthEndpoint` |
| 15 | Backup → restore into isolated DB → data + migration version verified; ledger invariants hold after restore (suite-wide balance asserts) | `TestPhase7BackupRestoreIsolated` (Go logical-dump fallback on this host; see KNOWN_ISSUES) |

## Real sandbox journeys (prior phases, preserved — not re-run in Phase 8)

| Journey | Status | Source |
|---|---|---|
| Bytid sandbox KYC: demographic mismatch rejected, correct record tiers up, simulator liveness pass, face-match to Tier 3, replay/failed-liveness/mismatch/expiry rejections | Verified in sandbox | `docs/KYC_FINAL_ACCEPTANCE_REPORT.md`, `docs/KYC_SECURITY_TEST_REPORT.md` |
| Monnify reserved account: fingerprint-before-provisioning, create → DB persist → Monnify read-back (acct ending 8604), duplicate same/new-key returns existing | Verified in sandbox (exactly one account) | `docs/SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md` |
| Monnify read-only: auth, bank list, wallet balance via PaySplit | Verified in sandbox | same report |
| Simulated ₦1,000 salary deposit via Monnify simulator | **BLOCKED — HTTP 403 (Cloudflare)** | same report; unchanged in Phase 8 |
| Live deposit webhook acceptance (needs public URL; sandbox deliveries unsigned) | **Pending** | Phase 5/6 acceptance reports |
| Monnify disbursement + MFA-approved payout; real cross-provider failover/failback | **Pending** (approval; failover disabled) | Phase 5/6 acceptance reports |

## Gaps honestly noted

- No Phase 8 end-to-end run used a real provider (by restriction).
  Journeys 1–15 are therefore **proof of the PaySplit side** against
  faithful fakes + real processes/DB, not proof of live provider
  behavior. Provider-side acceptance remains as tabled above.
- Journey 15's restore used the Go logical-dump fallback because
  `pg_dump`/`psql` are absent on this host (no sudo to install);
  the ops scripts themselves were syntax-checked in Phase 7 and
  remain unexercised with real client tools.
- Alert *delivery* to an external webhook receiver and Brevo email
  delivery were not exercised live (approval-gated / no Brevo sender;
  see traceability matrix).
