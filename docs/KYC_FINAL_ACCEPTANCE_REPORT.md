# KYC Final Acceptance Report — Identity Ownership

Date: 2026-12-06 · Basis: KYC_IDENTITY_OWNERSHIP_AUDIT.md (findings),
KYC_IDENTITY_OWNERSHIP_REMEDIATION.md (fixes), KYC_SECURITY_TEST_REPORT.md
(automated evidence), this report (real-sandbox evidence + final audit).

## Decision

**KYC identity-ownership controls: ACCEPTED for sandbox progression.**
The critical vulnerability (award tiers for another person's BVN/NIN by
submitting their demographics) is closed in code and proven closed in
the real Bytid sandbox for the demographic path. **Monnify provisioning
resumption is NOT yet granted by this report** — it additionally needs
the owner's explicit approval (separate step), and Phase 5/6 remain
pending for their own sandbox blockers (disbursements etc.).

## Actual provider sandbox results (Bytid sandbox, dev DB, owner-run)

| # | Check | Result | Backend confirmation |
|---|---|---|---|
| 1 | Positive demographic match (rename-first control) | HTTP 200, tier 1 | Provider verified record; profile match |
| 2 | **Negative: mismatched profile** (Jason vs Adaeze record, no rename) | **HTTP 422, tier 0** | Log `reason=first_name_mismatch`; attempt rejected, no snapshot |
| 3 | Liveness session create + sandbox simulator pass + direct retrieval | 201/pending → `passed`/`verified` | Bytid session reconciled server-side |
| 4 | BVN face match with that session | HTTP 200 → **Tier 3** | ~6.6s provider round-trip |
| 5 | Session replay | HTTP 422 (~0.4s) | DB `liveness_consumed=true`; local pre-provider rejection |
| 6 | Failed liveness (simulator) | Session `failed/rejected`; face-match spend 422 in ~0.7s; tier 3 preserved | Pre-provider claim check; DB consumed=false |
| 7 | Face mismatch (fixture …98) | Liveness passed → face match **422** (~2.1s provider round-trip), attempt rejected, tier 1 preserved | `not_matched` from Bytid; no snapshot |
| 8 | Expired session | Simulator `expired`; face-match spend **422 in ~0.6s** (local claim check), tier 1 preserved | DB latest liveness `failed` (expired finalize), consumed=false |

Account states after all tests (DB-verified): original account
**Tier 3 / verified**; isolated mismatch-probe account **Tier 1 /
verified**. No financial transactions were initiated; no Monnify
provisioning was performed (paused throughout).

## Automated (mock/fake-provider) evidence — not sandbox proof

Full suite `go test ./... -count=1` PASS; race subsets PASS
(kyc/payment/auth/middleware + KYC integration incl. concurrent
duplicate claims and concurrent session replay, exactly-one-winner).
Security suite (`tests/kyc_security_remediation_test.go`,
`tests/kyc_ownership_audit_test.go` inverted to secure expectations):
mismatched first/last/DOB, victim demographics, NIN knowledge-only,
duplicate BVN/NIN claims (sequential + concurrent), same-user
re-verification, profile rename reset (incl. after Tier 3 via
old-token test), stale webhook after rename, webhook fetch-by-reference,
session substitution, session replay (sequential + concurrent),
historical masked-only non-binding, fingerprint rotation duplicate
detection, demographic-only Tier 1 payout/provisioning denial,
Monnify mismatched-identity provisioning denial, production simulate
guard (`TestBytidSimulateSandboxOnly`, live-key client refuses).

## Remaining limitations and untested production capabilities

1. **Production Bytid behaviour is unproven**: real selfie-to-record-photo
   comparison strength, real liveness anti-spoofing, and any sandbox-only
   leniency differences cannot be established from sandbox tests. The
   controls are nevertheless env-independent (same matching/binding/
   claim logic on every path).
2. **NIN+liveness face match at Tier 2** is unit-policy-tested only
   (`tierForOutcome`); no sandbox or integration exercise yet. NIN plain
   matching now has an integration test (Tier 1).
3. **Bytid iGree (customer-consent BVN release), document checks,
   drivers licence/voter's card/passport/TIN** are supported by Bytid
   but **not implemented** in PaySplit (BVN/NIN only) — recorded as
   out-of-scope untested capabilities, not vulnerabilities.
4. **Duplicate-face detection** depends on the Bytid dashboard owner
   toggle; PaySplit rejects any non-`clear` status when present, but
   sandbox duplicate-face behaviour (same `face` string / …97 fixture)
   was not exercised against the real sandbox.
5. **Key rotation** is implemented and duplicate-detected across versions
   (automated), but no live rotation drill has been performed.
6. Historical masked-only verified records remain unbound by design;
   affected users must re-verify (fingerprint binds then).
7. Name-matching is strict (no diminutives): legitimate users whose
   profile name differs from the record must correct their profile
   (pre-verification) or re-verify after a rename reset. Documented in
   KYC_REVERIFICATION_RUNBOOK.md.

## Blockers before Monnify provisioning resumption

- Owner explicit approval to resume (separate single step).
- Provisioning must use the bound BVN (the Tier-3 account's verified
  number) — the binder enforces this in code; the sandbox exercise
  itself remains to be run and evidenced.
- Phase 5/6 external blockers unchanged (disbursement approval pending;
  failover disabled; MFA enabled).

## Final security status

Identity-ownership vulnerabilities K1–K8: **RESOLVED AND TESTED**
(automated) with sandbox negatives/positives above for the demographic,
liveness, face-match, replay, failed-liveness, face-mismatch and
expired-session paths. K10 (sandbox leniency): **UNVERIFIED** and no
longer relied upon. No remaining known bypass of the ownership gates
was found in this audit; production biometric strength remains the
provider's responsibility and is explicitly not claimed.
