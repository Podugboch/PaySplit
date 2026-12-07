# Phase 6 Final Acceptance — Redundant Payment Infrastructure

Date: 2026-12-06 · Auditor basis: PHASE_5_6_FINAL_AUDIT.md +
PHASE_5_6_REMEDIATION_REPORT.md (this remediation).

## Acceptance decision

**ACCEPTANCE PENDING — Phase 6 is NOT accepted as fully complete, and
automatic failover must not be enabled for real money in its current
evidence state.** Configuration remains fail-closed by default
(failover off, Monnify transfer off, no verification evidence recorded
in real deployments).

### What is complete

- Capability/health/circuit/currency/amount/bank/beneficiary/
  authorization-aware routing engine with persisted pre-call decisions;
  primary/secondary priority and hysteresis failback (mock-tested).
- **F3:** automatic cross-provider rerouting restricted to proven
  pre-submission rejections; post-submission outcomes never resubmit;
  ambiguous outcomes stay with the original provider; classification by
  documented codes (unrecognized ⇒ ambiguous). Explicit user retry is a
  separate, user-initiated path.
- **F4:** verification derives from scoped, immutable, expiring
  evidence; boolean flags alone authorize nothing.
- Funding awareness: provider-verified live balances only can authorize
  rerouting; operator snapshots never authorize; freshness enforced
  (stale blocks both providers when known); reservations + advisory
  locks + consumed-since-snapshot accounting prevent double allocation
  (concurrent tests pass, including `-race`).
- Canonical intents/provider attempts, cross-provider idempotency,
  one-active-attempt DB enforcement, immutable decision/audit history,
  admin-only audited controls, migrations 00007–00009 rollback-verified.
- Crash/restart recovery including **real process SIGKILL tests**
  re-run green after remediation; ledger balanced throughout.
- Full suite green after remediation: `go test ./... -count=1`, race
  subsets, `gofmt`/`vet`/`build` clean.

### Why acceptance is pending

1. **No real sandbox failover or failback has ever been exercised**
   (blocked on Monnify disbursement approval, resolvable test account,
   funded sandbox deposits, MFA posture decision, and owner approval
   for each financial exercise). Mock evidence is not sandbox evidence.
2. **Post-submission failover remains disabled by design** until
   provider non-execution guarantees are documented by both providers
   and demonstrated in sandbox (F3 external remainder). Any future
   re-enabling must pass that bar first.
3. **MFA:** with `MONNIFY_MFA_ENABLED=true` (default) Monnify is
   ineligible for unattended rerouting. Accepting Phase 6 for real
   failover requires an explicit, evidenced MFA posture decision.
4. The tree is **uncommitted** (individual-file PR workflow pending);
   acceptance must be recorded against a committed tree.

### Conditions to grant acceptance

Completion of the owner-approved sandbox programme in
PHASE_5_6_OUTSTANDING_TASKS.md (items 1–7) with per-capability F4
evidence recorded, one controlled sandbox pre-submission failover and
failback demonstrated under the remediated policy, committing the tree,
and reissuing this document as ACCEPTED. Until then Phase 6 remains
**implemented + automated-test verified + fail-closed by configuration;
not accepted for real-money automatic failover**.

## Evidence update — 2026-12-06 (later session)

Owner confirmed Monnify disbursement approval is still pending; MFA
remains enabled and automatic failover remains disabled by default.
Since the remediation: manual-retry safety hardened (open contradictory
discrepancies block retry before any debit; resolved discrepancies
unblock; concurrent retries debit/submit exactly once; unresolved
originals are never retryable) and Monnify deposit-discovery
reconciliation implemented. Full suite + real process-crash test re-run
green. Verdict unchanged: **ACCEPTANCE PENDING** — controlled sandbox
failover/failback and the external programme in
PHASE_5_6_OUTSTANDING_TASKS.md remain outstanding.


## KYC identity-ownership remediation update — 2026-12-06

KYC identity binding (HMAC fingerprints, authoritative profile matching,
rename-triggered reset, liveness-tier policy) is implemented and
automated-test verified; the one improperly awarded dev account was
contained (tier revoked, auditable, history preserved). No real-sandbox
re-verification has run yet (needs the owner-local HMAC key setup in
KYC_REVERIFICATION_RUNBOOK.md). Phase 6 acceptance remains **PENDING**;
automatic failover remains disabled by default.

## KYC ownership follow-up — 2026-12-06

Tier-1 demographic-only accounts now have no provisioning/payout
privileges (ownership gates at provisioning, payout creation, retry and
processing); rename-impersonation gains nothing without liveness-backed
face match bound to the same identity. Acceptance remains **PENDING**
pending the owner's negative sandbox test and the external programme.

