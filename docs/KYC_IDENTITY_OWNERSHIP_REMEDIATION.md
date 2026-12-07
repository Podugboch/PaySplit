# KYC Identity Ownership — Remediation Report

Date: 2026-12-06 · Baseline: `docs/KYC_IDENTITY_OWNERSHIP_AUDIT.md`
(preserved unmodified) · Checkpoint:
`~/paysplit-checkpoints/kyc-remediation-20261206/` (0700/0600, restoration
verified byte-identical, `.env` preserved and never modified).

## Containment (completed first)

- Dev-database review (aggregates only): exactly **1 user**, 1 verified
  KYC attempt, 0 masked-duplicate groups. Masked (`****1234`) identifiers
  cannot reliably establish duplicate usage — acknowledged; they are not
  used for any binding decision.
- The improperly awarded disposable test account was contained in a single
  auditable transaction: `kyc_tier 2 → 0`, `kyc_status → not_started`,
  live refresh token revoked, `audit_logs` entry
  (`kyc_privileges_revoked_identity_ownership`, actor
  `system_remediation`) recording prior tier/status and reason.
  Verification history preserved; user not deleted; database not reset.

## Findings and corrective implementation

### K1 — Authoritative name never compared to profile → FIXED
- Root cause: `applyIdentity` never read `Identity.FirstName/LastName/DOB`.
- Fix (`internal/kyc/service.go`): `authoritativeMismatch` compares the
  authoritative record against the **freshly re-read registered profile**
  (first + last, normalized: lowercase, punctuation stripped, whitespace
  collapsed) and against submitted demographics; DOB compared when both
  sides parse (layouts documented in code). Missing authoritative names
  fail closed. Mismatch → attempt rejected (generic outward error).
  Webhook path parses `data` names and, when absent, independently fetches
  the verification by reference (`GetVerificationByReference`) before
  applying the same checks.
- Tests: `TestKYCAudit_ProfileNameMismatchRejected`,
  `TestKYCSecurity_StaleWebhookAfterProfileRenameRejected`,
  `TestKYCSecurity_WebhookMissingNamesFetchesByReference`.

### K2 — User-supplied demographics trusted → FIXED
Submitted demographics are now only a secondary signal; the binding
control is authoritative-record-vs-profile (K1). Tests:
`TestKYCAudit_MismatchedSubmittedDemographicsRejected` (first/last/DOB),
`TestKYCAudit_ProfileDemographicsMismatchRejected`.

### K3 — NIN knowledge-only award → FIXED
NIN now requires the same authoritative name match (demographics are
optional in the request, but the returned record must match the profile).
Test: `TestKYCAudit_NINProfileMismatchRejected`.

### K4 — Duplicate identity across accounts → FIXED
- Keyed fingerprint: `internal/kyc/fingerprint.go` — HMAC-SHA256 with a
  dedicated secret (`KYC_IDENTITY_HMAC_KEY`, separate from JWT/refresh
  secrets), version-prefixed (`v1:<hex>`), computed over normalized digits
  + id type. Unkeyed hashes are never used. Missing/short key → KYC fails
  closed (`ErrNotConfigured`, no provider charge).
- DB: migration `00010` adds `identifier_fingerprint` + verified-name
  snapshot columns and a partial unique index on
  `(provider, id_type, identifier_fingerprint)` for verified rows —
  concurrent duplicate finalizes conflict at the database.
- Service: duplicate pre-check before the paid provider call (rejects
  claims bound to another account; same-user re-verification allowed and
  fingerprint cleared on the new attempt to satisfy the index).
- Tests: `TestKYCAudit_DuplicateBVNSecondClaimRejected`,
  `TestKYCSecurity_ConcurrentDuplicateClaims`,
  `TestKYCSecurity_SameUserReverificationAllowed`,
  `TestKYCSecurity_FingerprintRotationDuplicateDetected`,
  `TestIdentityFingerprintsKeyedAndVersioned`.

### K5 — Profile rename post-KYC → FIXED
`PATCH /v1/users/me` (`internal/user/handler.go`): when the legal name of
a verified/tiered user changes, one transaction updates the profile,
resets KYC to `not_started`/tier 0, revokes refresh tokens, and writes an
audit entry. Balances/ledger/history untouched; tier-gated operations
restrict immediately because tier is read from the DB per operation.
Test: `TestKYCAudit_ProfileChangeAfterKYCResetsTier`.

### K6 — Monnify identity unbound → FIXED
`payment.Service.Setup` (`internal/payment/account.go`) now requires, for
identity-requiring providers: tier ≥ 1 **and** a fingerprint match via
the injected `IdentityBinder` (wired in `app.go` to
`kyc.Service.BoundIdentityOwner`) — checked before any provider request.
KYC tier alone never substitutes for binding. Paystack provisioning takes
no BVN/NIN, so binding there is not applicable (documented).
Tests: `TestKYCAudit_MonnifyProvisioningDifferentIdentityRejected`,
`TestKYCSecurity_HistoricalMaskedOnlyNotBound`, updated F1 E2E flows.

### K7 — Existence-only provider success → FIXED
Missing authoritative names (or DOB when submitted) reject; verified
demographics are snapshotted onto the attempt (`SetVerifiedDemographics`).
Test: `TestKYCAudit_MissingAuthoritativeDataRejected`.

### K8 — Liveness/ownership evidence → POLICY CORRECTED
Tier policy (`tierFor`/`tierForOutcome`, `service.go`):
demographic-matched record alone (BVN or NIN, incl. selfie-only face
match) ceilings at **tier 1**; face match with passed liveness → BVN
tier 3 via liveness upgrade, NIN tier 2; standalone liveness still awards
nothing below tier 2. `DuplicateCheck` any non-`clear` status rejects.
Liveness sessions are ownership-checked before use
(`HasUsableLivenessSession`) and consumed on success (single-use);
substitution by another user and replay are rejected.
Tests: `TestKYCAudit_FaceMatchSelfieOnlyCeilingsTier1`,
`TestKYCAudit_LivenessOnlyDoesNotAwardTier`,
`TestKYCSecurity_LivenessSessionSubstitutionRejected`, replay assertion
in `TestKYCFlowAndWebhook`.

### K9/K10 — Sandbox vs production; webhook binding → ADDRESSED
Same matching rules apply to sync, webhook and (by construction)
reconciliation paths — there is a single decision point
(`applyIdentity`). Webhooks keep signature + 5-minute replay window +
pending-only finalization + reference binding to the attempt's user;
stale completions are evaluated against the *current* profile.
Sandbox-specific Bytid leniency remains **UNVERIFIED** (no repo evidence
either way); the controls no longer depend on it.

## Historical records

Migration 00010 leaves legacy rows with `identifier_fingerprint=''`.
They are **never** treated as bound (Monnify binding and duplicate checks
match only real fingerprints); affected users must re-verify, which now
binds the fingerprint. No fingerprints were fabricated for masked-only rows.

## Verification actually run

- `go test ./... -count=1` PASS · `-race` on kyc/payment/auth/middleware
  and KYC integration subsets PASS · `gofmt` clean · `go vet` clean ·
  `go build` OK. Migration rollback/reapply (incl. 00008–00010) PASS.
- All evidence is automated (fake Bytid + embedded PostgreSQL).
  **No real-sandbox KYC verification has been re-run under the new rules
  yet** — that requires the owner to add `KYC_IDENTITY_HMAC_KEY` to
  `.env` locally (see KYC_REVERIFICATION_RUNBOOK.md) and restart the API,
  after which the previously contained account must re-verify with a
  profile name matching the authoritative record.
- Monnify provisioning remains **paused** until the owner explicitly
  approves resumption after re-verification succeeds.

## Final security status per finding

K1 FIXED · K2 FIXED · K3 FIXED · K4 FIXED · K5 FIXED · K6 FIXED ·
K7 FIXED · K8 FIXED (policy; provider face/liveness semantics remain
provider-dependent) · K9 unchanged-secure · K10 UNVERIFIED (sandbox
leniency) with controls now independent of it.

## Follow-up — 2026-12-06 (rename impersonation + tier-1 privileges)

Owner review correctly noted the positive re-verification renamed the
profile BEFORE submitting, which does not by itself prove mismatch
rejection, and that demographic-only tier 1 was still too powerful.

- **Negative sandbox test** (mismatched profile, no pre-rename): see
  KYC_SECURITY_TEST_REPORT.md addendum for the actual result recorded
  after the owner ran it against the restarted server.
- **Tier-1 de-privileging (implemented):** demographic-only tier 1 now
  grants NO ownership-dependent privileges. Virtual-account provisioning
  (Paystack AND Monnify) requires tier >= 2; payout creation and retries
  require tier >= 2 (`ErrOwnershipEvidenceRequired`, HTTP 403);
  Monnify provisioning additionally requires fingerprint binding.
  Deposit crediting to already-provisioned accounts is unchanged
  (funds preservation); provisioning is the control point.
- **Rename impersonation:** renaming a tier-0 profile to the victim's
  name + demographic match yields only tier 1 (no privileges above).
  Escalation requires Bytid face-match + passed liveness bound to the
  same identity/session, which an impersonator's selfie cannot pass.
  All profile name changes are now audit-logged; verified renames reset
  KYC (previous turn) — including the rename-back proving reset.
- **Old tokens:** access tokens are stateless (role only); every gate
  reads tier from the DB, refresh tokens are revoked on reset. Test
  `TestKYCSecurity_OldTokenCannotBypassAfterRenameReset`.
- New tests: `TestKYCSecurity_RenameThenVerifyGrantsNoFinancialPrivileges`,
  `TestKYCSecurity_DemographicTier1CannotPayout`,
  `TestKYCSecurity_OldTokenCannotBypassAfterRenameReset`;
  F1/audit flows upgraded to liveness-backed tier 3 where provisioning
  is exercised. Full suite + race subsets PASS (see test report).


## Real sandbox negative evidence — 2026-12-06 (Bytid sandbox, dev DB)

Exercised by the account owner against the restarted remediated API
(`PAYMENT_PROVIDER=monnify`, Bytid sandbox key), values typed locally:

1. Renamed the test profile back to its original registered name
   (**Jason Adebayo**) — HTTP 200. (Rename-while-verified also reset
   the tier to 0 by design.)
2. Submitted the sandbox BVN belonging to **Adaeze Okafor** with her
   demographics, **without** renaming the profile to match —
   `POST /v1/kyc/bvn` → **HTTP 422**.
3. `GET /v1/kyc/status` → `kyc_status=rejected`, `kyc_tier=0`.

Backend confirmation (no identity values recorded):
- Server log: `kyc authoritative identity mismatch` with
  `reason=first_name_mismatch` at 2026-12-06T21:43:08+01:00, request
  status 422 — i.e. the authoritative record's first name was compared
  to the registered profile (Jason) and rejected for mismatch, not for
  provider field_matches (submitted demographics matched the record).
- DB (read-only check): user `kyc_status=rejected`, tier 0; latest BVN
  attempt `status=rejected`, fingerprint present (computed at
  submission), **no verified-demographics snapshot** (rejection occurred
  before snapshot/award), generic failure reason only.

This is the isolated negative test the earlier positive run lacked:
same BVN + same submitted demographics that previously awarded tier 2
now award nothing when the registered profile does not match.
Monnify provisioning remains paused until liveness-backed ownership
verification (tier >= 2) is demonstrated and the owner explicitly
approves resumption.

## Sandbox ownership evidence — 2026-12-06 (tier 3)

Against the restarted remediated API (Bytid sandbox): demographic BVN
match restored tier 1; a liveness session was created via PaySplit,
completed through Bytid's documented sandbox simulator (no personal
biometrics used), verified `passed` by direct retrieval, then BVN
face match with that session returned HTTP 200 and tier 3. Immediate
replay returned HTTP 422 in ~0.4s (local consumption rejection; DB
`liveness_consumed=true`), confirming single-use enforcement. This is
sandbox evidence only — production liveness/face-match strength remains
provider-dependent and unproven. Continuation: failed-liveness,
face-mismatch and expired-session sandbox negatives are being exercised
one step at a time; Monnify provisioning remains paused pending
explicit owner resumption approval.

## Sandbox evidence update — 2026-12-06 (failed liveness)

Failed-liveness negative test passed in the real Bytid sandbox:
simulator-failed session retrieved as failed/rejected, face match
spending it rejected pre-provider (422, ~0.7s local claim check; DB
`consumed=false`, tier 3 preserved). Face-mismatch (docs fixture
suffix 98), expired-session and cross-user sandbox negatives follow
one step at a time; automated equivalents already pass
(`TestKYCSecurity_FaceMismatchRejected`, `_ExpiredSessionRejected`,
`_LivenessSessionSubstitutionRejected`,
`_ConcurrentSessionReplaySingleUse`). Monnify provisioning remains paused.

## Sandbox evidence update — 2026-12-06 (face mismatch)

Real Bytid sandbox face-mismatch negative test passed: isolated
account at tier 1 spent a simulator-passed liveness session on the
documented `…98` fixture BVN; Bytid returned not_matched (2.1s provider
round-trip in logs; attempt row rejected, no snapshot), PaySplit
rejected with tier unchanged at 1, session consumed by the claim, and
the original Tier-3 account verified unaffected in DB. Remaining
sandbox negatives: expired session (next), then cross-user session
substitution if the owner elects to exercise it in sandbox (automated
coverage already passes). Monnify provisioning remains paused.

## Sandbox evidence update — 2026-12-06 (face mismatch + expiry + Tier 3)

Real Bytid sandbox: isolated-account face match on the documented
`…98` fixture reached Bytid (~2.1s), returned not_matched, PaySplit
rejected (tier 1 preserved; original Tier-3 account DB-verified
unaffected). Expired-session spend rejected locally pre-provider
(~0.6s; DB session failed/unconsumed). Earlier same-day evidence:
negative demographic mismatch (422/`first_name_mismatch`), simulator
liveness pass + direct retrieval, face-match → Tier 3, replay 422 via
consumption check. All recorded in KYC_FINAL_ACCEPTANCE_REPORT.md.
Monnify provisioning remains paused pending explicit owner resumption.
