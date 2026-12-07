# Automatic Failover Policy (Phase 6)

This document is the normative failover policy implemented by
`internal/payment/routing` (`FailoverAllowed`, `ClassifyOutcome`,
`Engine.Evaluate`) and enforced by the payout service.
**Automatic failover is disabled by default**
(`ROUTING_AUTO_FAILOVER_ENABLED=false`).

> **Remediation update (2026-12-06, F3):** automatic cross-provider
> failover is now restricted to **proven pre-submission rejections
> only**. Post-submission outcomes — including provider-reported
> `FAILED` statuses and authoritative HTTP rejections — **never**
> authorize an automatic second-provider submission, because no
> provider guarantee in evidence establishes that such an outcome
> cannot subsequently execute. A failed status alone is not a failover
> licence. Classification of provider failures is by documented
> response codes at the provider layer (unrecognized ⇒ ambiguous);
> free-text message matching is never used for financial outcomes.

## When failover IS allowed

Automatic cross-provider rerouting may occur only when the provider was
**provably never contacted** for this obligation:

- `pre_submission_rejected`: local circuit-breaker refusal before the
  call (`ProviderError.PreSubmission`), local validation failure before
  any network call, or routing itself selected another provider before
  any attempt existed (circuit open, disabled, unverified-by-evidence,
  insufficient/stale/unknown funding, unsupported bank/currency,
  authorization required — evaluated pre-submission, so no attempt
  exists on the skipped provider).

All conditions must hold:

1. Attempts budget: previous attempt count ≤
   `ROUTING_MAX_FAILOVER_ATTEMPTS` (default 1; hard cap 2 at startup).
2. Eligible target: a **different** provider passes every eligibility
   gate (evidence-based verification, funding, bank, beneficiary mode,
   health, circuit, currency/amount, authorization). The original
   provider is excluded in a failover context — automatic failover
   means *switching before submission*, not an immediate same-provider
   retry. Same-provider re-attempts remain the explicit manual-retry
   path (`RetryPayout`, a fresh user action with re-reserved funds).
3. No contradiction: no contradictory financial evidence exists for the
   intent (detected from persisted attempt state and critical
   `late_event_after_failover` discrepancies). Contradiction blocks
   **all** automatic submission pending administrator reconciliation.

On allowed pre-submission rerouting no financial call has been made to
the skipped provider, so no double-execution risk arises. User funds
stay reserved throughout (the ledger reservation from payout creation
is untouched by routing).

## When failover is NEVER allowed

| Previous outcome | Why |
|---|---|
| Transfer submitted, outcome unknown (timeout, lost response, 5xx after submission, transport error, **unrecognized provider response code/message**) | It may have executed. Ambiguity stays attached to the original provider; funds stay reserved; reconciliation via that provider only. |
| **`failed` status / authoritative HTTP rejection after submission** | **No provider guarantee in evidence establishes non-execution. The attempt is recorded terminal, the payout fails through the single-provider path (funds released once), and NO second provider is submitted automatically.** Revisit only with documented provider guarantees + sandbox disbursement evidence per provider. |
| Response lost after submission / successful transfer with dropped HTTP response | Verification via the original provider resolves it. |
| Processing / pending / queued | May still execute. |
| Awaiting authorization (incl. Monnify `PENDING_AUTHORIZATION`/MFA/OTP) | Customer/provider authorization flow is in flight; bypassing MFA is prohibited. While Monnify MFA is enabled on the account (`MONNIFY_MFA_ENABLED=true`, the default), Monnify is also ineligible for unattended automatic selection (`authorization_required`). |
| Awaiting settlement | Nonterminal by definition. |
| Successful transfer | Money already moved. |
| Reversed transfer | Money moved and returned; financial event needs the existing reversal path, not a silent second payment. |
| Status unknown / unparseable / unrecognized code | Treat as ambiguous. |
| Original provider status unverifiable | No authoritative evidence exists. |
| Contradictory evidence (e.g. late success after terminal failure) | Manual reconciliation only; critical discrepancy recorded (`late_event_after_failover`); all automatic submission blocked. |
| Circuit breaker opened after submission | A breaker opening is local availability evidence only. It is **never** evidence that an already-submitted payment failed. |

Provider error kinds `network_timeout`, `provider_unavailable`,
`rate_limited` and `ambiguous_outcome` are ambiguous by construction in
the gateway error model and always deny failover. Provider adapters map
**documented** response codes to kinds and default every unrecognized
outcome to ambiguous (Monnify: only D04/D06 are authoritative-rejection
codes; Paystack: HTTP-200 `status:false` envelopes are ambiguous).

## Eligibility gates for the reroute target

All must pass (stable reason codes are stored on the decision):

`not_registered`, `not_configured`, `provider_disabled`,
`admin_disabled`, `transfer_disabled`, `unverified`,
`missing_capability`, `health_unavailable`, `health_unknown`
(secondary only), `circuit_open`, `unsupported_currency`,
`amount_out_of_range`, `unsupported_bank`, `bank_unverified`,
`beneficiary_incompatible`, `authorization_required`,
`funding_unknown`, `funding_stale`, `funding_insufficient`,
`funding_currency_mismatch`, `funding_unverified_source`,
`sandbox_only_violation`.

Notes:

- A successful connectivity probe (`CheckHealth`) is **not** proof that
  payouts work; capability, evidence, funding and bank gates are
  independent, and the engine treats health as only one gate.
- **Verification is evidence-based (F4):** the descriptor's `Verified`
  is derived from the latest immutable evidence record for
  `(provider, actual environment, transfer_initiation)` in
  `provider_verification_evidence` — result `passed`, method and
  evidence reference present, unexpired. `ROUTING_<PROVIDER>_VERIFIED`
  flags and the legacy `provider_routing_status.verified` boolean
  **never** authorize routing by themselves. Authentication-only
  evidence, wrong-environment evidence (sandbox ≠ production) and
  expired evidence do not authorize disbursements. Record evidence via
  `POST /v1/admin/routing/providers/{provider}/verify` with
  `environment`, `capability`, `method`, `result`, `evidence_ref`
  (a bare `{"verified":true}` is rejected 400).
- **Bank compatibility (F2):** Monnify bank listing
  (`GET /api/v1/banks`, sandbox-verified read-only) plus live name
  enquiry are used at beneficiary creation/update to record verified
  `beneficiary_provider_mappings` per provider; routing requires that
  verified mapping (or Paystack recipient-registration proof).
  Mappings are invalidated on beneficiary detail changes and deletion.
  Static provider bank sets are never invented (`BankSupportKnown`
  stays false in production descriptors).
- **Funding (F4/liquidity):** only provider-retrieved balances
  (`source='provider_api'`, fetched live from documented APIs) can
  authorize failover. Operator-entered snapshots are recorded as
  `operator_manual`, are visible for operations, can block a provider
  (known-insufficient) and can **never** authorize failover
  (`funding_unverified_source`). Freshness: unknown funding blocks a
  secondary and is non-blocking only for the primary (no snapshot ever
  taken — the provider's own rejection decides); a **known but stale**
  snapshot (older than `ROUTING_FUNDING_FRESHNESS`, default 10m) blocks
  **both** providers; known-insufficient blocks both.

## Decision table

| Scenario | Action |
|---|---|
| Primary healthy/closed/funded | Submit to primary (attempt 1). |
| Primary circuit open before submission, secondary eligible | Submit to secondary (attempt 1, pre-submission reroute; no primary attempt). |
| Primary local pre-submission rejection (circuit opens between selection and call), secondary eligible | Attempt on primary recorded `rejected_before_submission` (history kept, **no external submission occurred**); submit to secondary. Funds reserved throughout. |
| Primary returns `failed` status or authoritative HTTP rejection **after submission** | Attempt recorded terminal; payout **failed** (funds released once); **no automatic submission to any other provider**. Manual user retry remains possible as a fresh explicit action. |
| Primary times out / response lost / unrecognized provider code | Verify via primary; unresolved → intent `unknown`, funds reserved, **no failover**, reconcile later via primary only. |
| Primary processing / MFA pending | Mark processing; **no failover**. |
| Secondary unverified-by-evidence / disabled / unfunded / unknown funding / bad bank / MFA required | No reroute. Terminal primary failure → payout failed, funds released. No submission ever → job retries later, funds stay reserved. |
| Both providers ineligible | No submission; no provider is charged. |
| Late success webhook for a terminal/superseded attempt | Never settles from it; critical discrepancy + audit event; further automatic submission blocked. |
| Duplicate webhook for the current attempt | Idempotent completion (single ledger settlement). |
| Worker crash after submission persisted | Recovery reconciles via owning provider; never resubmits, never fails over. |
| Worker crash after a pre-submission rejection | Intent reset to created with the rejected attempt in history; next `ProcessPayout` resumes rerouting to an eligible secondary (fresh selection excludes the rejected provider in failover context). |
| Worker crash after terminal failure recorded | Intent `failed`, payout `processing`; next `ProcessPayout` fails the payout (no resubmission). An explicit user retry may later re-attempt as a new attempt. |

## Configuration

`ROUTING_AUTO_FAILOVER_ENABLED=false` (default),
`ROUTING_MAX_FAILOVER_ATTEMPTS=1` (0–2),
`ROUTING_REQUIRE_PROVIDER_VERIFICATION=true` (must stay true when
failover is enabled; startup fails otherwise),
`ROUTING_<PROVIDER>_TRANSFER_ENABLED`, `ROUTING_<PROVIDER>_VERIFIED`
(legacy attestation flags — **insufficient alone**, see evidence note
above), `ROUTING_FUNDING_FRESHNESS`, buffers/fees,
`ROUTING_SANDBOX_ONLY`, `MONNIFY_MFA_ENABLED=true` (default; set false
only after Monnify support confirms MFA is disabled on the account).
No combination of flags waives verification-evidence, funding, bank,
circuit, health, authorization or capability gates.

## Explicit non-goals

- No automatic cross-provider fund transfers or real-money funding.
- No moving, reassigning or re-verifying submitted attempts.
- No admin force-failover endpoint (by design — see admin docs).
- No wallet debits of users' external bank accounts.
- No OTP submission or MFA bypass, ever.
