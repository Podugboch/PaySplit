# Phase 5/6 — Outstanding Tasks and External Blockers

Date: 2026-12-06 · Companion to PHASE_5_6_REMEDIATION_REPORT.md.
Everything code-side that can be resolved without real provider
operations is done and tested. The items below require owner action or
explicit approval. **No financial sandbox operation has been performed
in remediation; none will be without explicit owner approval, one clear
instruction at a time.**

## Owner actions required (in order)

1. **Monnify disbursement approval** — the dashboard toggle submitted in
   the Phase 5 session is still "Pending Approval". Nothing can be
   practised end-to-end until Monnify approves disbursements on the
   sandbox account. (Owner: check dashboard status; reply with the
   status in your own words — no credential values.)
2. **Monnify-approved resolvable test bank account** — name enquiry
   (`GET /api/v2/disbursements/account/validate`) currently returns
   404 "Invalid account details supplied" for Monnify's own documented
   example account and for sandbox-issued accounts. Owner to obtain from
   Monnify support a sandbox-resolvable account (or confirmation of the
   correct sandbox resolution behaviour). Until then F2 mappings record
   `unverified` in real sandbox (correct fail-closed behaviour).
3. **Approved sandbox identity data** — a BVN/NIN approved for sandbox
   reserved-account creation tests (never a real customer's). Needed to
   exercise the F1 workflow against the real Monnify sandbox.
4. **Explicit approval for sandbox financial exercises** — each of:
   creating a real sandbox reserved account via the app; funding it /
   simulated deposit; initiating a sandbox disbursement and handling
   its MFA step (or confirming MFA disability with Monnify support);
   Paystack sandbox transfer + successful resolution positives;
   configuring a public HTTPS webhook URL and delivering test webhooks;
   one controlled sandbox failover and failback under the remediated
   pre-submission-only policy. Approval must name the operation; each
   will be reported back with sanitized evidence only.

## Code/evidence tasks unlocked by the above

5. Record REAL verification evidence (F4 endpoint) per capability as
   each sandbox exercise passes: `authentication`, `bank_listing`,
   `balance_retrieval`, `collection`, `transfer_initiation` (sandbox,
   with expiry). Authentication evidence alone must never be recorded
   as transfer evidence.
6. Sandbox wallet funding confirmation for Monnify disbursements
   (balance endpoint already verified read-only; actual disbursement
   funding behaviour still needs a test once approval lands).
7. Decide/document Monnify MFA posture: either keep MFA enabled
   (Monnify then never eligible for unattended rerouting — accepted
   product limitation) or obtain Monnify support's written confirmation
   that MFA is disabled on the account, after which
   `MONNIFY_MFA_ENABLED=false` may be set and evidenced.
8. If post-submission failover is ever to be reconsidered: obtain
   written provider non-execution guarantees for `failed`/rejected
   disbursements from BOTH providers and demonstrate them in sandbox
   (including late-success contradiction handling). Until then the
   pre-submission-only policy stands permanently.
9. Commit the tree via the individual-file PR workflow (currently
   ~55 untracked + modified files on `feat/paysplit-backend`; upstream
   branch is gone) and record acceptance against the committed tree.
10. Create/refresh the remote backup of the pre-remediation checkpoint
    (`~/paysplit-checkpoints/phase5-6-remediation-20261206/`, mode 0600,
    contains `.env` — handle as a credential-bearing backup).

## Explicitly not outstanding

- Mock/integration coverage for F1–F4 and smaller findings: complete
  (see remediation report test inventory).
- Read-only sandbox evidence (auth/bank list/balance, both providers):
  verified and rechecked 2026-12-06.
- Documentation corrections: complete (this task list and the two
  acceptance documents are the last additions).

## Update — 2026-12-06 (later session, disbursement still pending)

Owner confirmed: Monnify disbursement request is **still pending
approval**. No bypass attempted; MFA remains enabled
(`MONNIFY_MFA_ENABLED` default true, untouched); automatic failover
remains disabled by default. `.env` unmodified.

### Completed in this session (independent of disbursement approval)

- **Manual-retry safety hardening:** `RetryPayout` refuses (409
  `contradictory_evidence`, no debit) while an open critical
  `late_event_after_failover` discrepancy exists; routing's contradiction
  check now only counts `open`/`acknowledged` discrepancies (admin
  resolution in `resolved`/`ignored` unblocks). Tests:
  `TestRetryRefusedWhileOriginalUnresolved`,
  `TestConcurrentRetriesDebitAndSubmitOnce` (single debit/submission),
  `TestRetryBlockedByContradictoryDiscrepancyUntilResolved` (API 409 →
  admin resolve → retry succeeds), `TestLateFailedWebhookAfterSuccessIsIgnored`.
- **Monnify deposit discovery (reconciliation):** `ReconcileDeposits`
  now also lists Monnify transactions per active reserved account,
  re-verifies each, attributes authoritatively and credits idempotently
  (`TestF1MonnifyDepositReconciliationDiscoversMissedWebhook`).
  Previously reconciliation was Paystack-only.
- **Read-only sandbox rechecks (2026-12-06):** Monnify login 200;
  Monnify v2 name enquiry for the documented example account still
  **404 "Invalid account details supplied"** (blocker persists);
  Paystack invalid-account resolution correctly **422** (endpoint +
  auth verified; positive resolution still needs a resolvable account);
  Paystack bank list 200 (299). No mutating operation performed.
- Full regression re-run: `go test ./... -count=1` PASS;
  `TestProcessCrashRecovery` PASS; gofmt/vet/build clean.

### Tests that can proceed independently of disbursement approval

Already green without any sandbox disbursement: all mock/integration
suites (F1–F4, routing, retry safety, reconciliation discovery,
webhook ordering/dedupe, crash recovery, ledger invariants).
Read-only sandbox checks (auth/bank list/balance/resolution negatives)
as above. **Nothing further can be sandbox-verified without owner
approval + the external items 1–4 above.**

### Approval requested for the next mutating step (one at a time)

**Step 1 (approval requested, not yet performed):** create exactly ONE
real Monnify sandbox reserved account through the PaySplit app
(`POST /v1/payments/virtual-account` with an owner-supplied approved
sandbox BVN/NIN for a KYC-verified test user), then read it back.
This is a mutating sandbox operation (creates a provider-side account;
no money moves, no disbursement). Owner must explicitly approve this
step and supply the approved sandbox identity data through the API
call itself (never by pasting credentials/identity into chat logs
beyond what the API call contains). Subsequent steps (funded simulated
deposit via Monnify simulator, resolution positives, webhook delivery,
any disbursement/MFA exercise, Paystack sandbox transfer) will each be
requested separately.


## Update — 2026-12-06 (Monnify simulator 403 blocker)

The ₦1,000 simulated-deposit test is blocked: the official Monnify
Payment Simulator (websim.sdk.monnify.com) returns Cloudflare HTTP 403
from the owner's browser and this server; no official server-side
simulation API for incoming reserved-account payments exists in the
Monnify docs, and checkout/test-card flows are not equivalent to a
reserved-account transfer. Next: owner read-only check of the Monnify
dashboard Developer → Simulator tab (Test Mode) to see whether incoming
reserved-account payments can be simulated there; otherwise raise with
Monnify support (quote the 403/CF-Ray from the browser attempt).
Everything else on this list is paused behind this or disbursement
approval; automated Phase 5/6 evidence is complete as recorded in the
remediation reports.
