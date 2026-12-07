# KYC Identity Ownership Security Audit

Date: 2026-12-06 · Trigger: during Bytid sandbox testing, a user
registered as **Jason Adebayo** verified a sandbox BVN belonging to
**Adaeze Okafor** and was awarded `kyc_tier=2`
(`POST /v1/kyc/bvn` → HTTP 200, `kyc_status=verified`).

Scope/method: code inspection of the complete KYC workflow plus isolated
automated security tests (`tests/kyc_ownership_audit_test.go`, fake Bytid
whose authoritative record is ADAEZE TEST OKAFOR). **Audit only: no
application code was modified, the active database was not modified, no
real sandbox accounts were created, and Monnify provisioning remains
paused pending remediation.** Tests named `*_VULNERABLE` pass today by
asserting the current vulnerable behaviour; they must be inverted as
each fix lands.

## Verdict

**Yes — this is a genuine identity-ownership vulnerability (HIGH/CRITICAL
in effect), not a sandbox-only quirk.** The plain BVN/NIN lookup path
awards KYC tiers (payout capability) based solely on (a) knowledge of a
victim's BVN/NIN number and (b) demographics *supplied by the attacker*
that match the victim's record. PaySplit never compares the authoritative
identity returned by Bytid against the registered profile. The same flaw
exists in the webhook path, which doesn't even parse the returned names.

Immediate containment note: the development database now contains at
least one improperly awarded tier-2 account from the reported incident.
Per this audit's constraints that database was **not** modified; the
owner should revoke/downgrade it (or re-verify it correctly) as the
first remediation step, and review `kyc_verifications` for other
mismatched awards. Monnify provisioning stays paused until then.

## Answers to the audit questions

**1. Does PaySplit compare the registered user's name against the
authoritative Bytid record? — NO (VULNERABLE).**
`applyIdentity` (`internal/kyc/service.go:347`) receives the full
`Identity` — the client parses authoritative `FirstName`/`LastName`/`DOB`
from Bytid's `data` object (`internal/kyc/bytid.go:93-114`,
`toIdentity` at `bytid.go:363`) — but **never reads those fields**. The
success decision is `mapOutcome` (`service.go:307`), which checks only
status, `FieldMatches`, face-match and duplicate-check flags. Profile
fields (`u.FirstName`/`u.LastName`) are not consulted anywhere in the
verification path. Test: `TestKYCAudit_ProfileNameMismatchStillAwardsTier_VULNERABLE`.

**2. Does it rely on user-supplied names instead of the registered
profile? — YES (VULNERABLE).**
`SubmitBVN` (`service.go:132`) and `SubmitNINInput` (`service.go:106`)
build the provider request from **request-supplied** demographics
(`identitySubmit.firstName/lastName/dob`, `submitIdentity:164`); the
registered profile is never substituted or cross-checked. An attacker
simply supplies the victim's demographics.

**3. Does Bytid return authoritative details / match results? — YES.**
`Identity` carries `FirstName`, `MiddleName`, `LastName`, `FullName`,
`DOB`, `Phone`, `Gender` (from `data`), plus `FieldMatches`
(per-field booleans comparing submitted demographics to the record),
`FaceMatch`, and `DuplicateCheck` (`bytid.go:93-114,363-385`).

**4. Does PaySplit validate those results before awarding a tier? —
PARTIALLY.** It validates `FieldMatches` (any explicit `false` →
rejected, `mapOutcome` loop at `service.go:312`), face-match when the
route requires it, and `DuplicateCheck.Status == "flagged"` only.
It does **not** validate: authoritative name/DOB vs profile, presence of
demographic data at all (missing record/field-matches still succeeds —
test `TestKYCAudit_MissingAuthoritativeDataStillAwardsTier_VULNERABLE`),
or `DuplicateCheck` statuses `returning`/`other_id`
(`service.go:317` — only `flagged` is rejected; a face already matched to
a *different* ID passes).

**5. Can a user verify another person's valid BVN or NIN? — YES
(VULNERABLE).** BVN: submit victim's number + victim's demographics
(test above, and the real sandbox incident). NIN: submit only the number
— `SubmitNINInput` sets `requireDemographics=false`, so knowledge of the
number alone awards tier 1 (`TestKYCAudit_NINOnlyKnowledgeAwardsTier_VULNERABLE`).

**6. Can the same BVN/NIN be linked to multiple accounts? — YES
(VULNERABLE).** Only a masked identifier is stored
(`MaskIdentifier`, `internal/kyc/models.go:90`); there is no identifier
hash and no uniqueness constraint across users
(`migrations/00001_core_schema.sql:48-65` — unique only on
`(provider, provider_reference)`). Test
`TestKYCAudit_DuplicateBVNAcrossAccounts_VULNERABLE`: two accounts both
tier-2 on the same BVN.

**7. Can the profile name change after KYC without re-verification? —
YES (VULNERABLE).** `PATCH /v1/users/me` (`internal/user/handler.go:45`
`updateMe`) freely edits first/last name at any tier; nothing resets
`kyc_tier`/`kyc_status` or triggers re-verification. Test
`TestKYCAudit_ProfileChangeAfterKYC_VULNERABLE`. This also defeats any
*prospective* profile-name comparison unless the verified snapshot is
stored separately from the mutable profile.

**8. Is the Monnify provisioning identity bound to the Bytid-verified
identity? — NO (VULNERABLE).** `payment.Service.Setup`
(`internal/payment/account.go:105`) gates identity-requiring providers
only on `u.KYCTier >= 1`; the BVN/NIN supplied at provisioning is never
compared to the KYC-verified identifier (impossible today beyond the
masked last-4, which is also not compared). Test
`TestKYCAudit_MonnifyProvisioningDifferentIdentity_VULNERABLE`:
KYC-verified against BVN-A, then provisioned Monnify with BVN-B → 201.

**9. Does sandbox behave differently from production? — Code path
identical; sandbox data behaviour UNVERIFIED.** The same client/service
code runs for `uvk_test_` and live keys (`BytidClient.IsSandbox`,
`bytid.go:200`, gates only the liveness *simulate* endpoint). The
incident occurred in sandbox, but every missing check above is in the
shared production path — production Bytid returning perfect
`field_matches` for attacker-supplied victim demographics would still
award the tier. Whether Bytid *sandbox* is additionally lenient about
returned data/field_matches could not be established from the repo
(the fake mirrors the documented production shape); classify that
sub-question **UNVERIFIED**, the vulnerability itself **env-independent**.

**10. Is liveness securely linked to the verified identity? — PARTIALLY
IMPLEMENTED.** Secure parts: liveness sessions are per-user verification
rows (`loadLiveness` ownership check, `service.go:681`); liveness alone
awards nothing (`tierFor` liveness only upgrades existing ≥2,
`service.go:482`; test `TestKYCAudit_LivenessOnlyDoesNotAwardTier`);
tier 3 requires face-match with `liveness == "passed"`
(`mapOutcome`, `service.go:307`); the simulate endpoint is sandbox-only
(`bytid.go:466` `ErrSandboxOnly` on live keys). Gaps: a **selfie-only**
face match (`liveness: not_checked`) still awards BVN tier 2 with no
liveness proof (test `TestKYCAudit_FaceMatchSelfieOnlyAwardsTier2` —
production strength there depends entirely on Bytid comparing the selfie
to the registry photo, which the fake cannot prove); PaySplit does not
check that a liveness session was issued for the same identity/reference
before face-match (relies on Bytid's `liveness_not_usable` errors);
`DuplicateCheck` `returning`/`other_id` are ignored.

## Findings register

| # | Finding | Classification | Severity | Evidence |
|---|---|---|---|---|
| K1 | Authoritative returned name/DOB never compared to registered profile (plain BVN/NIN lookup + webhook path; webhook struct doesn't even parse names — `service.go:777-786`) | **VULNERABLE** | **Critical** | Incident reproduction `TestKYCAudit_ProfileNameMismatchStillAwardsTier_VULNERABLE`; code `mapOutcome:307`, `applyIdentity:347` |
| K2 | Submitted demographics trusted via provider `field_matches` only; demographics taken from request, not profile | **VULNERABLE** (design root cause of K1) | High | `SubmitBVN:132`, `submitIdentity:164`; mismatch-of-submitted tests pass (rejected) proving the check that exists is on attacker-controlled input |
| K3 | NIN knowledge-only award (no demographics, no face) → tier 1 | **VULNERABLE** | High | `TestKYCAudit_NINOnlyKnowledgeAwardsTier_VULNERABLE` |
| K4 | Same BVN/NIN verifiable by unlimited accounts; no identifier hash/uniqueness | **VULNERABLE** | High | `TestKYCAudit_DuplicateBVNAcrossAccounts_VULNERABLE`; `models.go:90`, `00001:48-65` |
| K5 | Profile rename after KYC: no re-verification, no tier reset | **VULNERABLE** | Medium | `TestKYCAudit_ProfileChangeAfterKYC_VULNERABLE`; `internal/user/handler.go:45` |
| K6 | Monnify provisioning identity unbound to KYC-verified identity | **VULNERABLE** | High | `TestKYCAudit_MonnifyProvisioningDifferentIdentity_VULNERABLE`; `internal/payment/account.go:105` |
| K7 | Existence-only provider success (no data record, no field_matches) still awards tier | **VULNERABLE** | Medium-High | `TestKYCAudit_MissingAuthoritativeDataStillAwardsTier_VULNERABLE` |
| K8 | Selfie-only face match (liveness not_checked) awards tier 2; `DuplicateCheck` returning/other_id ignored | **PARTIALLY IMPLEMENTED** (provider-dependent) | Medium | `TestKYCAudit_FaceMatchSelfieOnlyAwardsTier2`; `mapOutcome:307-345` |
| K9 | Liveness-only awards nothing; tier-3 requires matched face + passed liveness; simulate sandbox-gated; liveness rows user-owned | **SECURE** (for those properties) | — | `TestKYCAudit_LivenessOnlyDoesNotAwardTier`; existing `TestKYCBytidFaceMatch` |
| K10 | Sandbox-vs-production leniency of Bytid responses | **UNVERIFIED** | — | Same code path both envs (`bytid.go:200`); no repo evidence of sandbox-specific response differences beyond test records in fakes |

Secure behaviours also verified: demographic mismatches *as submitted*
are rejected (`TestKYCAudit_MismatchedSubmittedDemographicsRejected`);
raw identifiers are never stored/logged/returned (masked only; existing
`TestKYCFlowAndWebhook` leak assertion passes); attempts finalize only
from `pending` (no double-finalize); webhook path shares `applyIdentity`
(single decision point to fix — but it must be given the names:
`bytidWebhookVerification` currently discards `data`).

## Root causes

1. **Verification proves "this BVN exists and these supplied demographics
   match its record" — PaySplit treats proof of *existence/knowledge* as
   proof of *ownership*.** The missing control is binding the
   authoritative record to the account holder (profile + a verified-name
   snapshot), not more provider checks of the same kind.
2. **Identifiers are stored only masked**, so uniqueness and
   cross-workflow binding (KYC ↔ Monnify provisioning) are impossible
   today by construction.
3. **Mutable profile is used as if it were verified attributes** — names
   editable post-KYC with no snapshot/reset semantics.

## Recommended remediation (not implemented in this audit)

1. **Compare authoritative record to registered profile in
   `applyIdentity` (both sync and webhook paths):** require
   `Identity.FirstName/LastName` present and matching the user's
   registered names (normalized case/whitespace; define middle-name and
   DOB policy explicitly — DOB compare only when both sides present).
   Mismatch → `rejected` + audit event. Parse names in the webhook struct.
   Fail closed when authoritative demographics are absent for tier-awarding
   outcomes (fixes K7).
2. **Stop sending attacker-controlled demographics as the only evidence:**
   send the *registered profile* demographics to Bytid (or send none and
   rely on (1)); keep `field_matches` as a secondary signal.
3. **Identifier uniqueness:** store an HMAC hash (peppered, like refresh
   tokens) of the normalized identifier at verification; add a partial
   unique index on verified `(provider, id_type, identifier_hash)`;
   second account claiming the same identifier → reject/manual review.
4. **Name-change handling:** store the verified name snapshot on the
   verification record; changing profile first/last name while tier ≥ 1
   resets KYC to unverified/tier 0 pending re-verification (or blocks
   the change). Compare against the snapshot, not the mutable profile.
5. **Bind Monnify provisioning:** at `payment.Setup`, compare the
   supplied identity's HMAC hash to the user's verified KYC identifier
   hash (from (3)); mismatch → reject. Until then, keep provisioning paused.
6. **Liveness policy:** require liveness-backed face match for tier ≥ 2
   (plain lookup ceiling tier 1), and reject `DuplicateCheck`
   `returning`/`other_id` for tier awards (or route to manual review).
7. **Containment now:** downgrade/re-verify the incident account in the
   dev database, scan `kyc_verifications` for verified rows whose
   masked identifier appears under multiple users, and keep Monnify
   provisioning paused until (1)+(5) land. Invert the `*_VULNERABLE`
   audit tests as each fix lands.

## Test evidence (this audit)

`go test ./tests/ -run TestKYCAudit -count=1 -v` — **11/11 PASS**
(3 control/secure behaviours + demographic-mismatch rejections +
7 vulnerability characterizations). Existing suites unaffected:
`go test ./internal/kyc/ ./internal/middleware/` PASS;
`TestKYCFlowAndWebhook`, `TestKYCBytidFaceMatch` PASS. All tests ran
against isolated embedded-PostgreSQL harness databases; the active
database was not modified and no sandbox accounts were created.
