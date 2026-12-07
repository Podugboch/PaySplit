# KYC Re-verification and Operations Runbook

Date: 2026-12-06 · Companion to KYC_SECURITY_ARCHITECTURE.md.

## One-time setup: identity HMAC key (owner action, values never in chat)

KYC tier-awarding now fails closed until a dedicated HMAC key exists.
The account owner adds it locally — never paste the value into chat,
tickets, or logs:

```bash
# in your own terminal, from the repo root — appends to .env locally
printf '\nKYC_IDENTITY_HMAC_KEY=%s\nKYC_IDENTITY_HMAC_KEY_VERSION=v1\n' "$(openssl rand -hex 32)" >> .env
grep -c '^KYC_IDENTITY_HMAC_KEY=' .env   # expect 1
```

Then restart the API/worker (`go run ./cmd/api`, `go run ./cmd/worker` or
Compose). Production startup refuses to boot without a ≥32-char key.
Back up `.env` as a credential-bearing file (0600). Losing this key
means every bound fingerprint becomes unverifiable (users must
re-verify); treat it like a signing secret.

## Re-verifying a contained account

Accounts whose tier was revoked by the identity-ownership remediation
(e.g. the disposable sandbox-probe user, reset to tier 0/`not_started`,
refresh tokens revoked, verification history preserved) re-verify by:

1. Logging in fresh (old refresh tokens are revoked).
2. Ensuring the **profile name exactly matches the authoritative record**
   for the BVN/NIN to be verified (`PATCH /v1/users/me` — unrestricted
   at tier 0). Name normalization: case-insensitive, punctuation ignored,
   whitespace collapsed; diminutives do not match.
3. Submitting KYC (`POST /v1/kyc/bvn` with matching demographics, or the
   face-match/liveness routes for higher tiers). Success binds the
   identity fingerprint to the account.
4. Provisioning Monnify collection accounts with the **same** BVN/NIN
   number that was KYC-verified; a different number is rejected (403
   `identity_mismatch`) before any provider call.

## Profile name changes after KYC

Changing first/last name on a verified account atomically resets KYC to
tier 0/`not_started`, revokes refresh tokens, and writes an audit entry.
Balances, ledger history and account ownership are preserved; financial
operations restrict immediately (tier is read from the DB). The user
then re-verifies per above. Phone-only changes do not reset KYC.

## Key rotation

1. Generate a new key locally; set `KYC_IDENTITY_HMAC_KEY_VERSION` to the
   new version (e.g. `v2`) and `KYC_IDENTITY_HMAC_KEY` to the new key.
2. Move the old entry into `KYC_IDENTITY_HMAC_PREVIOUS_KEYS`
   (e.g. `v1:<old-material>`), keeping it there permanently (dropping it
   makes pre-rotation fingerprints undetectable as duplicates and
   unbinds Monnify provisioning for users verified under it).
3. Restart API/worker. New verifications store `v2` fingerprints;
   duplicate detection and binding check all configured versions.
4. Optionally re-verify active users opportunistically to migrate their
   bound fingerprint to the current version (same-user re-verification
   keeps exactly one bound row).

## Investigating duplicate/mismatch signals

- Duplicate claims are rejected with the generic verification error
  (no enumeration): check `kyc_verifications` by
  `identifier_fingerprint` (current + previous versions) to find the
  bound owner; masked identifiers alone (`****1234`) collide innocently
  and prove nothing.
- Authoritative-mismatch rejections log only a reason code
  (`first_name_mismatch`, `dob_mismatch`, `missing_authoritative_name`, …)
  with user/verification ids — never identity values.
- Historical masked-only rows (`identifier_fingerprint=''`) are legacy
  and unbound by definition; affected users re-verify to bind.

## Incident containment record (2026-12-06)

Disposable sandbox-probe account: tier 2 → 0, status → `not_started`,
refresh tokens revoked, audit entry
`kyc_privileges_revoked_identity_ownership` written; the verified
attempt row remains for audit. Monnify provisioning stays paused until
the owner confirms re-verification under the new rules and explicitly
approves resumption.
