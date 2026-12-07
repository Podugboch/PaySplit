# Cross-Provider Idempotency (Phase 6)

## Layers

| Layer | Key | Guarantee |
|---|---|---|
| Financial obligation | `payouts.reference = payout:<allocation_id>` (canonical) + `payment_intents.payout_id` unique | Exactly one intent per payout; exactly one payout per allocation (Phase 1). |
| Provider attempt | `payment_attempts.provider_reference` (non-unique index; uniqueness enforced by row locks + deterministic derivation, not the index) + one-active-attempt index | Deterministic, provider-specific references (below). |
| User/API idempotency | `Idempotency-Key` middleware (unchanged) | Duplicate API calls return the original response; concurrent retries reserve once. |
| Ledger settlement | `payout_settle:<payout_id>`, `payout_reserve:<payout_id>`, `payout_reversal:<payout_id>` idempotency keys | Money moves at most once regardless of attempts/webhooks/workers. |
| Webhooks | Durable webhook events keyed `(provider, event_id)` (unchanged) | Duplicate deliveries are processed once; superseded-attempt events never settle. |

## Provider-specific references

Attempt references are derived deterministically from the canonical
payout reference, the **selected provider** and the attempt number:

- Attempt 1: the canonical reference itself (`payout:<allocation_id>`),
  preserving Phase 1–5 behaviour and existing provider-side history.
- Attempt N ≥ 2: `payout:<allocation_id>:<provider>:<N>`
  (for example `payout:<uuid>:monnify:2`).

Properties:

- The same logical attempt always re-derives the same reference, so a
  crashed worker that retries after persisting the attempt reuses the
  intent's stored reference instead of minting a new one — resubmission
  after a crash is prevented by intent state, not by reference luck:
  a submitted intent is only ever *verified*, never resubmitted.
  **Remediation (F3): this also applies after terminal failures —
  post-submission outcomes never trigger an automatic second-provider
  attempt.**
- A Monnify reference is never a Paystack reference and vice versa;
  references are resolved per provider (`GetAttemptByReference(provider,
  reference)`, `Registry.Ownership`). A reference presented to the wrong
  provider matches nothing.
- Beneficiary handles follow the same rule: Paystack recipient codes
  (`beneficiaries.recipient_code`, issued by the Paystack registrar) are
  only ever sent to Paystack. Monnify attempts carry an explicit
  destination and no recipient code (`routing.PrepareDestination`).

## Concurrency guarantees

- **One active attempt per intent** is enforced three ways: payout+intent
  `FOR UPDATE` row locks, guarded intent state transitions
  (`created→submitted` only), and the partial unique index
  `payment_attempts_one_active_uidx` on
  `state IN ('submitted','processing','unknown')`.
- Multiple workers racing `ProcessPayout` for one payout produce exactly
  one provider submission (proven by `TestRoutingConcurrentWorkersSubmitOnce`);
  losers reconcile the winner's attempt.
- Concurrent manual retries reserve funds once (Phase 4 guarantee,
  unchanged; `TestConcurrentPayoutRetriesReserveOnce`).
- Concurrent failover evaluations for *different* payouts cannot
  double-allocate provider liquidity (advisory locks + reservations;
  `TestRoutingConcurrentFundingAllocation`).

## Crash semantics

| Crash point | Persisted state | Recovery |
|---|---|---|
| Before routing tx commits | Intent `created`, no attempt | Next run re-evaluates routing from scratch. |
| After tx commit, before network call | Intent `submitted`, attempt exists, provider saw nothing | Reconciliation verifies with owner; provider reports unknown reference → stays submitted/unknown. **No blind resubmission, no failover.** Manual review if it never resolves. (Phase 5 behaviour, preserved.) |
| During/after network call, response lost | Intent `submitted`/`unknown` | Verify via owner; authoritative answer settles or fails. Never fail over. |
| After terminal-failure mark (post-submission) | Intent `failed`, payout `processing`, funds reserved | Next `ProcessPayout` **fails the payout** (no resubmission anywhere). Only an explicit user retry may make a fresh selection attempt. (Remediation F3 — supersedes the previous failover-resume behaviour.) |
| After pre-submission rejection persisted | Intent `created`, rejected attempt in history, funds reserved | Next `ProcessPayout` resumes rerouting in failover context (previous provider excluded). |
| After failover attempt persisted | Intent `submitted` on new provider | New attempt is owned by the new provider; the old attempt cannot be touched by its webhooks (superseded guard). |

## What idempotency does *not* promise

**Remediation update:** post-submission automatic failover is now
disabled entirely (F3). A provider-reported `failed` outcome can no
longer trigger a second-provider attempt, so the contradiction scenario
above cannot arise from automatic behaviour. If a provider contradicts
its own terminal failure after PaySplit has failed the payout (and any
later explicit user retry may have submitted elsewhere), the late
success is recorded as a critical discrepancy, the ledger stays
single-settlement, and administrators reconcile manually — PaySplit
still cannot un-execute an external transfer, which is exactly why the
automatic path was removed.

## Remediation addendum — 2026-12-06

Crash-semantics corrections: after a terminal failure is recorded,
restart recovery follows the single-provider outcome (payout failed,
funds released once) — there is no automatic failover attempt to resume.
Resume-to-secondary exists only after a **pre-submission** rejection
(intent reset to created; routing re-evaluates in failover context and
excludes the rejected provider). Explicit user retries
(`RetryPayout`, `manual_retry` jobs) are a separate, user-initiated path
making one fresh selection; they are never triggered automatically.

