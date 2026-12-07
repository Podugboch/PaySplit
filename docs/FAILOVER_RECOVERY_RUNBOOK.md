# Failover Recovery Runbook (Phase 6)

## Normal operations

1. Check provider posture: `GET /v1/admin/routing/status` (admin).
   Confirm per provider: verified, health, circuit, funding freshness.
2. Check failures: `GET /v1/admin/routing/failovers` and
   `GET /v1/admin/routing/decisions?intent_id=<uuid>`.
3. Check stuck money: `GET /v1/admin/routing/unresolved` and
   `GET /v1/admin/routing/queued-payouts`.

## Primary provider (Paystack) outage

- Circuit opens after repeated availability failures. **New** payouts
  are evaluated pre-submission: if Monnify is fully eligible (verified,
  enabled, fresh funding, verified bank mapping, healthy, circuit
  closed) and automatic failover is enabled, they submit to Monnify as
  attempt 1. Otherwise they are not submitted at all
  (`ErrNoEligibleProvider`): the job backs off and retries while funds
  stay reserved. **Do not** force submission.
- Already-submitted Paystack attempts keep reconciling via Paystack.
  Breaker state never changes their outcome.

## Secondary provider (Monnify) is currently NOT real-failover ready

Until `/docs/PHASE_5_TEST_REPORT.md` sandbox blockers clear, expect:
no Monnify credentials → not registered/configured → funding unknown →
bank mapping unverified. Every gate fails closed independently; fixing
one flag is never sufficient. Activation checklist (all required):

1. Real Monnify sandbox credentials in the deployment `.env` (never commit).
2. `MONNIFY_ENABLED` credentials complete + `MONNIFY_SOURCE_ACCOUNT_NUMBER` set.
3. Sandbox disbursement verified end-to-end (single transfer, MFA behaviour
   at the sandbox amount, terminal-status semantics, webhook signatures).
4. `ROUTING_MONNIFY_TRANSFER_ENABLED=true`, `ROUTING_MONNIFY_VERIFIED=true`
   (or admin verify endpoint), `ROUTING_AUTO_FAILOVER_ENABLED=true`.
5. Authoritative funding snapshot recorded via admin endpoint and kept fresh.
6. Beneficiary bank mapping verified for affected beneficiaries (Monnify
   account-validation result recorded as `verified` mapping).
7. `POST /v1/admin/routing/funding-snapshots` repeated on the freshness
   cadence; watch `funding_decision` values in routing decisions.

## Paystack recovery / failback

- The circuit half-opens after `BREAKER_RECOVERY_PERIOD`, then closes
  after consecutive probe successes (`BREAKER_SUCCESS_THRESHOLD`).
- Even after Paystack is healthy again, **new** payouts keep using an
  eligible secondary during `ROUTING_RECOVERY_STABLE_PERIOD` (default
  2m of continuously observed healthy+closed state) to prevent flapping.
- Failback affects only new unsubmitted intents. In-flight Monnify
  attempts are never moved; their webhooks/reconciliation stay Monnify.

## Ambiguous outcomes (`unknown` intents)

1. Do **not** fail over, do **not** release funds, do **not** retry the
   payout manually while the intent is nonterminal.
2. Reconciliation (`ReconcilePayouts`, scheduler-driven) verifies via the
   owning provider only. Check provider dashboards for the reference.
3. A signed webhook from the owning provider resolves it.
4. If the provider confirms the transfer does not exist / terminally
   failed, the intent transitions accordingly and the normal
   failover-or-release path proceeds.
5. If evidence contradicts (success after terminal failure), a critical
   `late_event_after_failover` discrepancy is recorded. Resolve the
   discrepancy through the admin discrepancy workflow after manual
   provider reconciliation; ledger entries are never edited directly.

## Worker crash / restart during failover

- State is entirely in PostgreSQL; restart the worker normally.
- `created` intent → routing re-evaluates. `submitted` intent → verify
  only. `failed` intent + `processing` payout → failover resumes.
  `unknown` → waits for authoritative evidence. No code path resubmits
  blindly or moves an owned attempt.

## Funding exhaustion

- Symptoms: routing decisions with `funding_insufficient` /
  `funding_unknown`; secondary never selected.
- Action: verify the provider balance from the provider dashboard,
  top up **at the provider** through its own merchant facilities
  (PaySplit never moves money between providers automatically), then
  record a fresh snapshot via the admin endpoint.
- Remember fees and the configured buffer are subtracted.

## Rolling back Phase 6

Set `ROUTING_AUTO_FAILOVER_ENABLED=false` and restart API+worker. The
legacy single-provider path resumes immediately; routing tables and
history remain for audit. Migration `00007` rollback is available via
goose Down but is **not** the recommended rollback (it drops the audit
trail tables); prefer the config switch.

## contacts/escalation

Provider dashboards are the source of truth for executed transfers.
PaySplit logs contain only error *classes* — never credentials, account
numbers or raw provider payloads — so provider-side investigations need
references from `payment_intents` / `routing_decisions` (admin endpoints).

## Remediation addendum — 2026-12-06 (read before enabling anything)

1. **Post-submission failover is disabled (F3).** A provider `failed`
   status or HTTP rejection after submission fails the payout; it is
   NOT retried on the other provider automatically. Only proven
   pre-submission rejections (circuit open before any call, eligibility
   reroute) may select the secondary automatically.
2. **Verification is evidence-based (F4).** Record scoped evidence via
   `POST /v1/admin/routing/providers/monnify/verify` with
   `environment`, `capability: "transfer_initiation"`, `method`,
   `result: "passed"`, `evidence_ref` (and expiry). Boolean-only
   requests are rejected. Sandbox evidence never authorizes production.
3. **Bank mappings (F2)** are recorded automatically at beneficiary
   creation/update through each provider's own bank list + name enquiry
   (`beneficiary_provider_mappings`, with provenance). Check
   `GET /v1/admin/routing/status` descriptors before enabling.
4. **MFA:** while `MONNIFY_MFA_ENABLED=true` (default) Monnify fails the
   authorization gate for unattended payouts. Set it false only after
   Monnify support confirms MFA is disabled on the account — never to
   bypass a pending MFA challenge on a live transfer
   (`PENDING_AUTHORIZATION` stays processing, funds reserved).
5. **Contradictory evidence:** late success after terminal failure
   creates a critical `late_event_after_failover` discrepancy and
   blocks further automatic submission for that intent. Operators
   review it under Discrepancies, reconcile with the provider
   out-of-band, and resolve via the admin discrepancy workflow; do not
   force-settle from webhook evidence.
6. Still blocked externally: Monnify disbursement approval, a
   Monnify-approved resolvable test account for name enquiry, funded
   sandbox deposits, and any real controlled failover/failback exercise
   (explicit owner approval required — see PHASE_5_6_OUTSTANDING_TASKS.md).

