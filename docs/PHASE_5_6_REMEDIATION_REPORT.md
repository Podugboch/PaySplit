# Phase 5 and Phase 6 — Corrective Remediation Report

Date: 2026-12-06 · Baseline: `docs/PHASE_5_6_FINAL_AUDIT.md` (preserved
unmodified as historical evidence) · Branch: `feat/paysplit-backend`
(uncommitted; no commit/push/merge performed, per instructions) ·
Phase 7 remains on hold.

## Checkpoint and baseline (completed first)

- Persistent checkpoint: `~/paysplit-checkpoints/phase5-6-remediation-20261206/`
  (directory mode 0700; tarball + SHA256SUMS mode 0600 — the tarball
  contains `.env`, which was preserved unmodified and never printed).
  Contents: full working tree including `.git`, all modified and untracked
  files (aider tags cache excluded). Restoration to a scratch directory
  verified **byte-identical** (`diff -qr` clean for worktree and `.git`).
  Tarball sha256 recorded in the checkpoint's `SHA256SUMS.txt`.
- Baseline regression on the pre-remediation tree:
  `go test ./... -count=1` **PASS** (63.3s wall; `tests` pkg 60.7s),
  plus the audit session's `gofmt` clean / `go vet` clean / `go build` OK
  and `TestProcessCrashRecovery` PASS. No test was modified before baseline.

## Final verification (post-remediation, actual results)

| Command | Result |
|---|---|
| `gofmt -l .` | Clean |
| `go vet ./...` | Clean |
| `go build ./...` | OK |
| `go test ./... -count=1` | **PASS** (81.3s wall; `tests` pkg 78.9s) |
| `go test -race ./internal/payment/... ./internal/resilience/` | **PASS** |
| `go test -race ./tests/ -run 'TestRouting\|TestF3\|TestF4'` | **PASS** (69.9s) |
| `PAYSplit_PROCESS_CRASH_TEST=1 go test ./tests/ -run TestProcessCrashRecovery` | **PASS** (real binaries, SIGKILL mid-transfer + at claim) |
| Read-only sandbox recheck (login/banks/balance, both providers) | HTTP 200 — see sandbox report addendum. **No mutating sandbox operation was performed.** |

Migration rollback/reapply (`TestMigrationsRollbackAndReapply`, now
covering 00008/00009) passes as part of the full suite.

---

## F3 — Unsafe post-submission failover → **RESOLVED AND TESTED** (automatic path); provider guarantees **BLOCKED BY EXTERNAL REQUIREMENT** for any future re-enabling

- **Original finding:** post-submission terminal failures authorized
  automatic cross-provider resubmission despite no provider
  non-execution guarantee; Monnify envelope failures classified by an
  untested message-substring heuristic.
- **Root cause:** `routing.FailoverAllowed` allowed
  `authoritative_terminal_failure`; Monnify `do()` mapped every
  `requestSuccessful=false` to `ErrInvalidRequest`;
  `payout.messageLooksAmbiguous` guessed ambiguity from free text.
- **Changed files/functions:**
  - `internal/payment/routing/routing.go` — `FailoverAllowed`: terminal
    outcomes now denied (`post_submission_terminal_no_automatic_failover`);
    package safety-model comment rewritten. `CheckFunding`: known-but-stale
    blocks all providers (F7).
  - `internal/payment/monnify/client.go` — `do()`: envelope failures classify
    by documented `responseCode` only (D04→insufficient funding,
    D06→invalid request; **everything else ambiguous**, code preserved in
    `RawStatus`); local validation errors (missing source account, missing
    BVN/NIN) marked `PreSubmission`.
  - `internal/payment/monnify/adapter.go` — local destination validation
    marked `PreSubmission`.
  - `internal/payment/paystack/adapter.go` — `ProviderError`: HTTP-200
    envelope failures (`status:false`) classify `ErrAmbiguous`.
  - `internal/payout/routing.go` — `messageLooksAmbiguous` **deleted**;
    `submitRoutedTransfer` classifies solely by provider-layer kinds;
    `outcomeFromAttempt` + discrepancy check wire contradictory detection;
    explicit-retry (`manual_retry`) context added; stale-automatic-job vs
    explicit-retry race fixed (`intentFailed` gate).
  - `internal/payout/service.go` — `ProcessPayoutExplicitRetry` +
    `manual_retry` job payload from `RetryPayout`; `completePayout` records
    critical discrepancy on late success after terminal failure.
  - `internal/app/app.go` — worker handler dispatches `manual_retry` jobs to
    `ProcessPayoutExplicitRetry`.
- **Corrective implementation:** automatic cross-provider submission now
  occurs ONLY after proven pre-submission rejection (local circuit refusal,
  local validation, or pre-submission provider selection). Post-submission
  terminal failures fail the payout (funds released once, attempt history
  kept). Ambiguous/unknown outcomes verify through the original provider
  only and stay `unknown` with funds reserved. Explicit user retries remain
  possible as a fresh, user-initiated attempt (never automatic failover,
  never on contradictory evidence).
- **Regression tests:** `TestF3EnvelopeFailuresAreAmbiguousNeverFailOver`
  (currently-being-processed + unknown message; asserts intent `unknown`,
  paystack submissions=1, monnify=0, reservation held, reconcile via owner
  only), `TestF3MonnifyPendingAuthorizationStaysProcessing`,
  `TestF3ReversedTransferNeverFailsOver`,
  `TestF3ContradictoryEvidenceBlocksResubmission`,
  `TestF3ExplicitUserRetryAfterTerminalFailure` (worker `manual_retry`
  job end-to-end), `TestUnrecognizedEnvelopeFailureIsAmbiguous`,
  `TestDocumentedEnvelopeCodesClassifyDeterministically` (D04/D05/D06/D07),
  `TestPaystackEnvelopeFailure200IsAmbiguous`,
  `TestRoutingTerminalFailureNeverFailsOver`,
  `TestRoutingLateSuccessAfterTerminalFailureNeverResubmits`,
  `TestRoutingResumeAfterTerminalFailureNeverResubmits`,
  `TestRoutingResumeAfterPreSubmissionRejectionFailsOver`,
  updated `TestFailoverPolicyMatrix` /
  `TestTerminalFailureNeverFailsOverAndPreSubmissionMaxAttempts`.
  Timeout/lost-response/concurrent/process-termination cases remain covered
  by `TestRoutingAmbiguousOutcomeNeverFailsOver`,
  `TestRoutingConcurrentWorkersSubmitOnce` (also `-race`), and
  `TestProcessCrashRecovery` (real SIGKILL). All assert **external
  submission counts**, intent states, attempt ownership, reserved funds,
  funding reservations and ledger balance.
- **Remaining limitation:** re-enabling post-submission failover requires
  documented provider non-execution guarantees + sandbox disbursement
  evidence per provider (external; see OUTSTANDING_TASKS). Until then the
  safe behaviour above is the permanent automatic policy.

## F1 — Broken Monnify collection workflow → **RESOLVED AND TESTED** (application/mock); real-sandbox deposit **BLOCKED BY EXTERNAL REQUIREMENT**

- **Original finding:** `payment.Service.Setup` never supplied BVN/NIN and
  never persisted `provider_account_reference`; app-provisioned Monnify
  accounts could not be created nor attributed.
- **Root cause:** gateway `VirtualAccount` had no reference field; Setup
  ignored identity entirely; KYC stores only masked identifiers (raw
  numbers are discarded by design), so the number must be supplied
  transiently at setup time.
- **Changed files/functions:**
  - `internal/payment/account.go` — `IdentityInput`, `ErrIdentityRequired`,
    `ErrKYCRequired`, optional `IdentityRequired()` provisioner gate;
    identity-requiring providers demand tier≥1 KYC + valid 11-digit
    BVN/NIN **before any provider call**; `provider_account_reference`
    persisted (`NULLIF` for Paystack); duplicate-safe insert (unique-index
    conflict → return existing account).
  - `internal/payment/handler.go` — `create` parses optional
    `identity_type`/`identity_number` (bounded body), maps errors to
    400 `identity_required` / 403 `kyc_required`.
  - `internal/payment/gateway/models.go` — `VirtualAccount.ProviderAccountReference`.
  - `internal/payment/monnify/adapter.go` — sets the reference; ambiguous
    creation recovers via deterministic-reference lookup; `GetVirtualAccount`
    + `CapVirtualAccountVerification`; `IdentityRequired()`,
    `AuthorizationSatisfied()`; preferred-bank forwarding restricted to
    code-like values.
  - `internal/payment/gateway/resilient.go` — forwards `IdentityRequired()`
    and `AuthorizationSatisfied()` signals.
  - `internal/app/app.go` — beneficiary registration nil-safe wiring (below)
    so `PAYMENT_PROVIDER=monnify` can start with explicit call-time errors.
  - `internal/beneficiary/service.go` — nil-registrar guards in Create/Update.
- **Tests:** `TestF1MonnifyCollectionEndToEnd` (KYC user → API setup →
  fake-Monnify reserved account → persisted reference → verified deposit
  webhook → attribution → savings split → balanced ledger; asserts raw
  identity is not persisted and duplicate setup creates nothing twice),
  `TestF1MonnifySetupRequiresKYCAndIdentity`,
  `TestF1MonnifyAmbiguousProvisioningRecoversByReference`. No direct
  `virtual_accounts` inserts in the F1 E2E flow.
- **Remaining limitation:** a REAL sandbox deposit/transfer still needs
  disbursement approval, approved sandbox identity data, and a resolvable
  Monnify test account — external blockers (OUTSTANDING_TASKS). The
  workflow is proven against the fake provider via the real app paths.

## F2 — Missing beneficiary bank mapping workflow → **RESOLVED AND TESTED** (application/mock); Monnify resolution **BLOCKED BY EXTERNAL REQUIREMENT** in real sandbox

- **Changed:** migration `00008` (provenance columns);
  `routing.Repository.UpsertBeneficiaryMapping` extended with
  method/verified_at; `beneficiary.Service.WithMappingVerification` +
  `recordMappings`/`invalidateMappings` wired in `app.go` from the Monnify
  registry bank directory. Beneficiary create records the registration
  provider's mapping (`recipient_registration`) and verifies the secondary
  provider live (its own bank list contains the code **and** name enquiry
  succeeds with matching account name → `verified`; otherwise
  `unverified` with precise provenance). Updates re-verify; deletes
  invalidate. Bank codes are never assumed interchangeable; unverified
  mappings never authorize routing (engine gate unchanged).
- **Tests:** `TestF2BeneficiaryCreationRecordsVerifiedMappings`,
  `TestF2MonnifyResolutionFailureRecordsUnverifiedMapping` (creation still
  succeeds; mapping unverified — the exact real-sandbox behaviour today),
  `TestF2BeneficiaryUpdateInvalidatesAndReverifiesMappings`,
  `TestF2VerifiedMappingEnablesPreSubmissionReroute` (app-created mapping
  enables routing; no direct inserts).
- **Remaining limitation:** real Monnify name enquiry is sandbox-blocked
  (404 for all probed accounts), so in real sandbox mappings record
  `unverified` and Monnify stays ineligible — correctly fail-closed.

## F4 — Evidence-based provider verification → **RESOLVED AND TESTED**

- **Changed:** migration `00009` (`provider_verification_evidence`,
  immutable trigger, scope checks); `routing.Repository` evidence methods
  (`RecordVerificationEvidence`, `LatestVerification`,
  `HasValidVerification`, `VerifiedForTransfer`);
  `routing/admin.go` verify endpoint rewritten (boolean-only → 400;
  scoped evidence required; `{"verified":false}` = recorded revocation);
  descriptor derivation in `app.go` and `payout/routing.go` now comes only
  from valid evidence (flags/status boolean ignored for eligibility).
- **Tests:** `TestF4EvidenceScopedVerificationGates` (boolean-alone,
  expired, authentication-only, bank-listing-only, sandbox-for-production,
  failed-latest — all blocked with zero Monnify submissions),
  `TestF4AdminVerifyEndpointRequiresEvidence` (403 non-admin, 400 boolean,
  200 scoped evidence → reroute authorized), `TestF4MonnifyMFAEnabledBlocksReroute`.
- **Remaining limitation:** none in code. Recording REAL sandbox evidence
  requires the external sandbox exercises in OUTSTANDING_TASKS; until then
  no evidence record exists in real deployments and Monnify remains
  unverified for transfers (correct).

## Smaller findings (§6 of the audit)

| Finding | Fix | Test evidence | Status |
|---|---|---|---|
| MFA eligibility hardcoded-satisfied | `MONNIFY_MFA_ENABLED` config (default true); adapter `AuthorizationSatisfied()`; resilient forwarding; descriptor `RequiresAuthorization=true` for Monnify only | `TestF4MonnifyMFAEnabledBlocksReroute`; descriptor gates suite | RESOLVED AND TESTED |
| BankSupportKnown unwired | Documented intentional-false with F2 verified mappings as the bank-compatibility source; builder comment | F2 tests + engine bank gates | RESOLVED AND TESTED |
| Contradictory detection unwired | `outcomeFromAttempt` success-status detection + discrepancy EXISTS check in routing tx + discrepancy recorded on late success (`completePayout`) | `TestF3ContradictoryEvidenceBlocksResubmission`, late-success test | RESOLVED AND TESTED |
| Primary stale-funding contradiction | `CheckFunding`: known-stale blocks all providers; docs corrected | `TestPrimaryUnknownFundingAllowedButSecondaryBlocked` (extended) | RESOLVED AND TESTED |
| Stale automatic job vs explicit retry race (found during remediation) | `intentFailed` gate: reset intents are left to their `manual_retry` job | `TestF3ExplicitUserRetryAfterTerminalFailure` | RESOLVED AND TESTED |

## Documentation correction (§10)

Updated: PHASE_5_TEST_REPORT, PHASE_6_TEST_REPORT,
SECONDARY_PROVIDER_INTEGRATION, SECONDARY_PROVIDER_SANDBOX_TEST_REPORT
(addendum), PROVIDER_CAPABILITIES, AUTOMATIC_FAILOVER_POLICY (rewritten),
PROVIDER_LIQUIDITY_MANAGEMENT, CROSS_PROVIDER_IDEMPOTENCY,
FAILOVER_RECOVERY_RUNBOOK (addendum), PAYMENT_ROUTING_ARCHITECTURE
(addendum), PAYMENT_GATEWAY_ARCHITECTURE, README, OpenAPI (virtual-account
identity body, evidence-based verify endpoint, funding-snapshot semantics),
Postman (verify example body), `.env.example` (`MONNIFY_MFA_ENABLED`,
F4 flag note). Created: this report, PHASE_5_6_OUTSTANDING_TASKS.md,
PHASE_5_FINAL_ACCEPTANCE.md, PHASE_6_FINAL_ACCEPTANCE.md. The original
audit (`PHASE_5_6_FINAL_AUDIT.md`) is preserved unmodified.

## Acceptance verdicts

- **Phase 5: ACCEPTANCE PENDING** — see PHASE_5_FINAL_ACCEPTANCE.md.
- **Phase 6: ACCEPTANCE PENDING** — see PHASE_6_FINAL_ACCEPTANCE.md.

Neither phase is declared fully complete: mandatory real-sandbox
requirements (disbursements, funded deposits, resolution positives,
signed webhook delivery, controlled failover/failback) remain external
and unperformed, and the tree remains uncommitted per instructions.

## Follow-up addendum — 2026-12-06 (retry safety + Monnify discovery)

After the remediation above, with disbursement approval still pending
(owner-confirmed; no bypass, MFA untouched, failover still disabled):

- **Manual-retry safety (RESOLVED AND TESTED):** `RetryPayout` now
  refuses with `ErrContradictoryEvidence` (HTTP 409
  `contradictory_evidence`) before debiting while an open/acknowledged
  `late_event_after_failover` discrepancy exists; the routing
  contradiction check likewise only counts open/acknowledged records
  (admin resolution unblocks). Unresolved originals (processing/
  unknown) were already non-retryable and are now test-locked, as is
  concurrent-retry single-debit/single-submission.
  Files: `internal/payout/{service.go,models.go,handler.go,routing.go}`;
  tests `tests/retry_safety_test.go` (4 tests).
- **Monnify deposit discovery (RESOLVED AND TESTED, mock):**
  `ReconcileDeposits` now also discovers Monnify deposits per active
  reserved account (`payout/deposit_reconcile.go`
  `reconcileMonnifyDeposits`, `Repository.ListCollectionAccountsByProvider`,
  `Deps.DepositProviders` wired in `app.go`). Previously discovery was
  Paystack-only. Test: `TestF1MonnifyDepositReconciliationDiscoversMissedWebhook`
  (missed webhook → discovered → attributed → split → idempotent rerun).
- **Read-only resolution rechecks:** Monnify v2 validate (documented
  example) still HTTP 404; Paystack invalid-account resolve HTTP 422.
  No mutating sandbox operation performed; approval for the first such
  step is requested in PHASE_5_6_OUTSTANDING_TASKS.md.
- Re-verification: `go test ./... -count=1` PASS (93.7s),
  `TestProcessCrashRecovery` PASS (80.0s), gofmt/vet/build clean.

