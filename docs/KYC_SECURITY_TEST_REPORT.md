# KYC Security Test Report (identity-ownership remediation)

Date: 2026-12-06 · All tests use the fake Bytid (authoritative record
ADAEZE TEST OKAFOR, DOB 1990-01-15) and isolated embedded-PostgreSQL
test databases. **No real-sandbox KYC verification has been run under
the new rules yet** — automated evidence only.

## Commands and results

| Command | Result |
|---|---|
| `go test ./... -count=1` | PASS (107s; incl. migration rollback/reapply through 00010) |
| `go test -race ./internal/kyc/ ./internal/payment/... ./internal/auth/ ./internal/middleware/` | PASS |
| `go test -race ./tests/ -run 'TestKYCAudit\|TestKYCSecurity\|TestKYC\|TestConcurrentDuplicateClaims'` | PASS |

## Security regression suite (`tests/kyc_security_remediation_test.go`, `tests/kyc_ownership_audit_test.go`)

| Test | Asserts |
|---|---|
| `TestKYCAudit_MatchingIdentityControl` | Matching profile+record+submitted demographics → tier 1 |
| `TestKYCAudit_MismatchedSubmittedDemographicsRejected` (first/last/DOB) | Submitted mismatch → 422, tier 0 |
| `TestKYCAudit_ProfileNameMismatchRejected` | Victim demographics under attacker's profile → 422, tier 0 (the incident) |
| `TestKYCAudit_ProfileDemographicsMismatchRejected` | Attacker's own demographics vs victim BVN → 422 |
| `TestKYCAudit_NINProfileMismatchRejected` | NIN knowledge-only under mismatched profile → 422 |
| `TestKYCAudit_DuplicateBVNSecondClaimRejected` | Second account claiming same BVN → 422; exactly 1 verified bound row |
| `TestKYCAudit_ProfileChangeAfterKYCResetsTier` | Rename after KYC → tier reset to 0 |
| `TestKYCAudit_MissingAuthoritativeDataRejected` | Verified-without-data response → 422, tier 0 |
| `TestKYCAudit_FaceMatchSelfieOnlyCeilingsTier1` | Selfie-only face match → tier 1 ceiling |
| `TestKYCAudit_LivenessOnlyDoesNotAwardTier` | Liveness pass alone → tier 0 |
| `TestKYCAudit_MonnifyProvisioningDifferentIdentityRejected` | Provisioning with different BVN → 403, zero provider calls; bound BVN → 201 |
| `TestKYCSecurity_ConcurrentDuplicateClaims` | Racing duplicate claims → exactly one tier-1 winner |
| `TestKYCSecurity_SameUserReverificationAllowed` | Same-user re-verify → success, one bound fingerprint row |
| `TestKYCSecurity_StaleWebhookAfterProfileRenameRejected` | Webhook completing after rename → rejected vs current profile |
| `TestKYCSecurity_WebhookMissingNamesFetchesByReference` | Nameless webhook → authoritative fetch by reference → tier 1 |
| `TestKYCSecurity_LivenessSessionSubstitutionRejected` | Another user's liveness session → 422 |
| `TestKYCSecurity_HistoricalMaskedOnlyNotBound` | Legacy masked-only verified row → provisioning 403; real re-verification binds → 201 |
| `TestKYCSecurity_FingerprintRotationDuplicateDetected` | Pre-rotation (v0) fingerprint still blocks duplicate claim under v1 |
| `TestIdentityFingerprintsKeyedAndVersioned` (unit) | Keyed, versioned, deterministic, normalized, no raw leakage, short keys unconfigured |
| `TestClientIPHandlesIPv4AndIPv6`, `TestLoginOverIPv6Succeeds` | (Bundled login fix) IPv6 loopback no longer 500s login |

Existing suites updated to the new policy and passing:
`TestKYCFlowAndWebhook` (profile corrected pre-verification; plain BVN →
tier 1; standalone liveness no upgrade; liveness-backed face match →
tier 3; session replay rejected), `TestKYCBytidFaceMatch` (selfie-only →
tier 1; BVN+liveness → tier 3; second user uses a distinct BVN),
`TestTierFor`/`TestTierForOutcome` (new ceilings),
`TestF1MonnifyCollectionEndToEnd` + ambiguous-provisioning + deposit
reconciliation tests (real KYC flow with bound identity).

## Coverage notes and limits

- Face-match/liveness provider behaviour is exercised through the fake
  Bytid (matched/not_checked/passed semantics per documented shapes);
  production Bytid selfie-to-record-photo comparison strength is
  **provider-dependent and not proven by these tests**.
- Webhook fetch-by-reference is tested against the fake's
  `/v1/verifications?reference=` shape implemented in the client.
- Key rotation is tested at fingerprint + duplicate-detection level;
  a full live rotation drill (restart with new current key) is an
  operations exercise (see runbook), not an automated test.
- No test contacts a real sandbox; no raw BVN/NIN appears in test
  assertions or logs (test fixtures use the documented sandbox record).

## Addendum — 2026-12-06 (rename impersonation + tier-1 privilege removal)

New tests (all PASS in the full-suite run):
`TestKYCSecurity_RenameThenVerifyGrantsNoFinancialPrivileges`
(rename to victim + demographic tier 1 → provisioning 403; attacker
selfie face-match rejected; still 403),
`TestKYCSecurity_DemographicTier1CannotPayout` (tier 1: zero payouts,
allocation failed, funds preserved),
`TestKYCSecurity_OldTokenCannotBypassAfterRenameReset` (pre-reset access
token → provisioning 403 via DB tier gate; revoked refresh → 400).
F1/Monnify flows now upgrade via liveness-backed face match (tier 3)
before provisioning; `TestVirtualAccountProvisioningAndIdempotency`
sets the ownership-verified precondition explicitly.
Commands: `go test ./... -count=1` PASS; race subsets (kyc, payment,
auth, middleware, KYC integration incl. concurrent duplicates) PASS;
gofmt/vet/build clean. Real-sandbox negative-test evidence is recorded
in the remediation report addendum once the owner runs it.


## Addendum — real Bytid sandbox negative test (2026-12-06)

Owner-executed against the dev API (Bytid sandbox key, values local):
profile renamed back to the original registered name (HTTP 200; tier
reset to 0 by the rename rule), then BVN submission for a different
person's sandbox record with that person's demographics →
**HTTP 422**, `kyc_status=rejected`, `kyc_tier=0`. Backend log reason:
`first_name_mismatch` (authoritative record vs registered profile);
DB shows the attempt rejected with fingerprint present and no verified
snapshot. This is REAL sandbox evidence (not mock): the previously
exploitable path now rejects. Automated suites remain as listed above;
sandbox face-match/liveness positives are still outstanding (next
ownership-verification steps, Monnify provisioning still paused).

## Addendum — real sandbox liveness + face-match evidence (2026-12-06)

Owner-executed against the dev API (Bytid sandbox key; values local):

1. Demographic tier-1 restore: rename + BVN → HTTP 200, tier 1.
2. Liveness session created via PaySplit API → HTTP 201, `pending`.
3. Sandbox simulator completion (`POST /v1/kyc/liveness/{id}/simulate`,
   documented Bytid sandbox hook, no camera/biometrics) → HTTP 200,
   status `passed`; direct retrieval via PaySplit polling of Bytid
   (`GET /v1/kyc/liveness/{id}`) → `passed`, verification `verified`.
4. BVN face match with that session → **HTTP 200, tier 3**.
5. Immediate replay with the same session → **HTTP 422 in ~0.4s**
   (vs ~6.6s for the provider-backed first call). Backend cause
   confirmed: PaySplit's single-use consumption check
   (`liveness_consumed` metadata now true in DB; pre-provider-claim
   rejection) — not a provider round-trip. DB confirms user
   `verified`/tier 3 and latest liveness row verified+consumed.

Classification: steps 3–4 are **Bytid sandbox** evidence (simulator-
completed liveness; sandbox face-match outcome by fixture). They prove
the PaySplit binding/claim/consumption/tier logic end-to-end against
the real Bytid sandbox API, not production biometric strength.

## Addendum — remaining automated security tests (2026-12-06)

New automated tests (fake Bytid, isolated DBs), all PASS in the full
suite: `TestKYCSecurity_FailedLivenessRejected` (failed session awards
nothing, downgrades nothing, cannot be spent),
`TestKYCSecurity_FaceMismatchRejected` (suffix-98 photo mismatch →
422, tier stays 1), `TestKYCSecurity_ExpiredSessionRejected`,
`TestKYCSecurity_ConcurrentSessionReplaySingleUse` (4 racing spends →
exactly one 200; atomic claim at submit time). Cross-user substitution
already covered by `TestKYCSecurity_LivenessSessionSubstitutionRejected`;
production simulate rejection by the existing client guard test
(`ErrSandboxOnly` on live keys). Sandbox repetitions of failed/
mismatched/expired paths follow in subsequent owner steps; automated
results above are NOT sandbox evidence.

## Addendum — real sandbox failed-liveness evidence (2026-12-06)

Owner-executed against the dev API (Bytid sandbox): new liveness
session created (201/pending), completed via the documented sandbox
simulator with `outcome=failed` (HTTP 200), retrieved directly from
Bytid via PaySplit polling as `failed`/`rejected`, then BVN face match
spending that session → **HTTP 422**, account tier unchanged at 3.
Backend confirmation: the face-match request completed in ~0.7s
(vs ~6.6s for the provider-backed successful match), DB shows the
latest liveness row `rejected` with `liveness_consumed=false` — the
rejection is PaySplit's pre-provider claim check (session not verified),
before any Bytid face-match call and before any new BVN attempt row.
Automated equivalents: `TestKYCSecurity_FailedLivenessRejected`,
`TestKYCSecurity_ExpiredSessionRejected` (local, fake Bytid).

## Addendum — real sandbox face-mismatch evidence (2026-12-06)

Isolated mismatch-probe account (demographic tier 1 on a BVN ending
`98`, Bytid's documented face-mismatch fixture): liveness session
created (201/pending), completed via sandbox simulator (`passed`),
then BVN face match with that session → **HTTP 422**, tier remains 1.
Backend confirmation: the face-match request took ~2.1s (provider
round-trip; compare ~0.4–0.7s for local pre-provider rejections and
~6.6s for the successful match), a BVN attempt row was created and
finalized `rejected` with no verified snapshot, and the session shows
consumed (validly claimed, then Bytid returned not_matched →
PaySplit `mapOutcome` rejected). Original Tier-3 account verified
unaffected in DB. Automated equivalent:
`TestKYCSecurity_FaceMismatchRejected` (local fake Bytid).

## Addendum — expired-session sandbox evidence (2026-12-06)

Isolated account: session created (201/pending), sandbox-simulator
`expired` (200), direct retrieval `expired`, face-match spend →
**HTTP 422 in ~0.6s** (local claim check, no provider call; DB latest
liveness `failed`/unconsumed), tier remains 1. Automated equivalent:
`TestKYCSecurity_ExpiredSessionRejected`.
