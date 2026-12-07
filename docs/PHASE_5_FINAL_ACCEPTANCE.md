# Phase 5 Final Acceptance — Secondary Payment Provider Integration

Date: 2026-12-06 · Auditor basis: PHASE_5_6_FINAL_AUDIT.md +
PHASE_5_6_REMEDIATION_REPORT.md (this remediation).

## Acceptance decision

**ACCEPTANCE PENDING — Phase 5 is NOT accepted as fully complete.**

### What is complete

- Provider-neutral gateway with Paystack (primary/default) and Monnify
  (secondary, registered only when configured) adapters; contract-tested.
- Monnify authentication (token cache/refresh), bank listing, wallet
  balance: **real-sandbox verified read-only** (2026-12-06 recheck:
  login 200, 374 banks, positive balance).
- App-level Monnify collection workflow (F1): KYC-gated, transient
  BVN/NIN, persisted `provider_account_reference`, ambiguous-provisioning
  recovery, duplicate-safe — proven end-to-end against the fake provider
  through the real API (`TestF1MonnifyCollectionEndToEnd`).
- Beneficiary bank mapping workflow (F2) with provenance; unverified
  mappings never authorize routing.
- Deposit attribution, exactly-once splitting, webhook durability/
  dedupe/late-event handling, reconciliation: automated-test verified.
- Migration 00006 (+00008 provenance) with rollback/reapply verified.

### Why acceptance is pending

Mandatory real-sandbox requirements remain unperformed/blocked:

1. Monnify disbursement approval still PENDING — no transfer, MFA flow,
   or transfer-verification has ever been exercised in sandbox.
2. Monnify name enquiry is sandbox-blocked (404 for all probed accounts,
   including Monnify's own documented example) — no successful real
   resolution, hence no real verified Monnify bank mapping can yet exist.
3. No funded sandbox deposit has demonstrated
   collection → attribution → split against the real provider.
4. No real signed Monnify webhook delivery has been tested (sandbox
   deliveries are unsigned; no public URL configured).
5. Paystack sandbox positives (successful resolution, dedicated-account
   provisioning, deposits, transfers) are not evidenced — read-only
   auth/balance/banks only.

### Conditions to grant acceptance

Owner-approved sandbox exercises completing items 1–5 above with
sanitized evidence recorded per capability (F4 evidence records), after
which this document can be reissued as ACCEPTED with the evidence
references. Until then Phase 5 remains
**implemented + mock-tested + partially (read-only) sandbox-verified**.

## Evidence update — 2026-12-06 (later session)

Owner confirmed Monnify disbursement approval is still pending; no
bypass attempted and MFA remains enabled. Since the remediation:
(i) manual-retry safety hardened (contradictory-discrepancy gate at
retry time, unresolved-original refusal, concurrent-retry single debit);
(ii) Monnify deposit discovery implemented in reconciliation
(per-reserved-account listing + verification, idempotent);
(iii) read-only resolution rechecks: Monnify name enquiry still 404 for
the documented example account; Paystack invalid-account resolution
still correctly 422. Verdict unchanged: **ACCEPTANCE PENDING** — the
remaining items are the owner-approved real-sandbox exercises listed in
PHASE_5_6_OUTSTANDING_TASKS.md (first approval requested there).


## KYC identity-ownership remediation update — 2026-12-06

The KYC ownership vulnerability was remediated (authoritative
profile matching, fingerprint uniqueness/binding, rename reset,
liveness policy). Monnify provisioning is identity-bound and remains
**paused** pending owner-approved re-verification under the new rules
and explicit resumption approval. Phase 5 acceptance remains
**PENDING** for the sandbox reasons above.

## KYC ownership follow-up — 2026-12-06

Demographic-only tier 1 no longer authorizes provisioning or payouts
(tier >= 2 liveness-backed ownership required; Monnify additionally
fingerprint-bound). Real-sandbox negative test (mismatched profile,
no pre-rename) requested from owner. Acceptance remains **PENDING**;
Monnify provisioning paused.

