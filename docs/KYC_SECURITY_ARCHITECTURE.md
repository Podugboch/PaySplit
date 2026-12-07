# KYC Security Architecture (post-remediation)

Date: 2026-12-06 · Implements the controls in
KYC_IDENTITY_OWNERSHIP_REMEDIATION.md. Companion runbook:
KYC_REVERIFICATION_RUNBOOK.md. Test evidence: KYC_SECURITY_TEST_REPORT.md.

## Principles

1. **Existence ≠ ownership.** A provider "verified" response proves an
   identity record exists and (with submitted demographics) matches.
   Ownership additionally requires: the authoritative record matches the
   account holder's registered profile, face/liveness evidence for
   higher tiers, one-account-per-identity binding, and binding of any
   later identity use (e.g. Monnify provisioning) to the same fingerprint.
2. **Fail closed.** Missing keys, missing authoritative fields,
   unparseable DOBs, unknown duplicate-check statuses, unbound sessions
   and stale contexts never award privileges.
3. **No raw identifiers at rest.** BVN/NIN are never stored or logged;
   only masked display values, keyed HMAC fingerprints, and the
   authoritative demographic snapshot (names/DOB returned by the provider
   for the account holder's own record).

## Identity fingerprinting and rotation

- `KYC_IDENTITY_HMAC_KEY` (dedicated secret, ≥32 chars recommended hex via
  `openssl rand -hex 32`), `KYC_IDENTITY_HMAC_KEY_VERSION` (default `v1`),
  `KYC_IDENTITY_HMAC_PREVIOUS_KEYS` (`v0:<material>,...` for rotation).
- Fingerprint: `version + ":" + hex(HMAC-SHA256(key, "paysplit-kyc-identity-v1:"+type+":"+digits))`
  (`internal/kyc/fingerprint.go`). Current version is primary; duplicate
  detection computes fingerprints under **all** configured versions, so
  rotation does not break uniqueness. Database unique index
  `(provider, id_type, identifier_fingerprint)` over verified rows is the
  concurrent-claim backstop.
- Production startup fails without a ≥32-char key
  (`internal/config/config.go` validation). In non-production, tier-awarding
  submissions fail closed with `ErrNotConfigured` when unconfigured.
- Historical masked-only rows have fingerprint `''` and are never bound.

## Matching rules (single decision point: `applyIdentity`)

Applied identically to synchronous responses, webhooks (with
fetch-by-reference fallback), for BVN and NIN:

1. Provider outcome must pass `mapOutcome` (status verified; no explicit
   field mismatch; face matched when the route requires it;
   `DuplicateCheck` absent or `clear`).
2. Authoritative first/last names must be present and must equal the
   **current registered profile** names (fresh DB read at decision time),
   after normalization (lowercase, punctuation stripped, whitespace
   collapsed; no fuzzy/diminutive matching).
3. Authoritative DOB, when present, must parse and equal any submitted
   DOB; submitted demographics must also equal the authoritative record
   (provider `field_matches` alone is never trusted).
4. The identity fingerprint must not already be verified-bound to another
   account (pre-check before the paid call + DB unique index + conflict
   handling at finalize; same-user re-verification allowed).
5. On success the authoritative demographics are snapshotted onto the
   attempt (`verified_first_name/last_name/dob`).

Legitimate discrepancies (e.g. profile "Ada" vs record "Adaeze") are
handled by rejecting the attempt with a generic error; the user corrects
their profile name to the authoritative record (unrestricted at tier 0)
and re-applies. There is no manual override of the matching check.

## Tier policy (ownership evidence ladder)

| Evidence | Tier ceiling | Financial privileges |
|---|---|---|
| Identity record exists, demographics match profile (BVN or NIN plain lookup, incl. selfie-only face match with liveness `not_checked`) | 1 | **None ownership-dependent**: no virtual-account provisioning, no payouts/withdrawals (tier-1 payout limits are additionally zeroed by the ownership gate, not just limits config) |
| Face match with **passed liveness** session (NIN) | 2 | Provisioning + payouts at tier-2 limits (with identity binding where applicable) |
| BVN face match with passed liveness session | 3 (via liveness upgrade) | Provisioning + payouts at tier-3 limits |
| Standalone liveness session passed | no award below tier 2; tier 3 only if already ≥ 2 | — |

Liveness sessions are bound to the requesting user in PaySplit's DB,
must be verified + unconsumed to be spent on a face-match submission,
and are consumed on success (substitution and replay rejected). The
`simulate` endpoint remains sandbox-gated at the Bytid client
(`ErrSandboxOnly` on live keys).

## Profile changes

Changing first/last name on a verified/tiered account atomically resets
KYC to `not_started`/tier 0, revokes refresh tokens, and writes an audit
entry (`internal/user/handler.go`). Phone-only changes do not reset.
Balances and ledger history are preserved; tier-gated operations are
evaluated from the DB, so restrictions apply immediately (access tokens
carry no tier claim). Re-verification re-binds under the rules above.

## Provider provisioning binding (Monnify)

For ALL collection providers, `payment.Setup` requires tier ≥ 2
(ownership evidence); for identity-requiring providers (Monnify) it
additionally requires `IdentityBinder` match — the supplied BVN/NIN's
fingerprints (all key versions) must resolve to a verified KYC record
owned by the requesting user — checked **before** any provider request.
Missing binder configuration fails closed. Paystack provisioning takes
no BVN/NIN, so binding is not applicable there (documented in code).

## Webhooks

Signature + 5-minute replay window and event-id dedupe precede payload
handling. Verification events are bound by `provider_reference` to the
owning user's pending attempt only; names are parsed from `data` when
present, otherwise the authoritative result is fetched independently by
reference. Only `pending` attempts finalize (no stale/duplicate upgrades),
and the full matching pipeline above runs at decision time against the
current profile.

## Configuration summary

| Variable | Required | Notes |
|---|---|---|
| `KYC_IDENTITY_HMAC_KEY` | production | Hex ≥32 chars recommended; dedicated secret |
| `KYC_IDENTITY_HMAC_KEY_VERSION` | no (default `v1`) | Bump on rotation, move old key to previous |
| `KYC_IDENTITY_HMAC_PREVIOUS_KEYS` | rotation only | `v0:<material>,...` |
| `BYTID_API_KEY`, `BYTID_WEBHOOK_SECRET` | existing | Unchanged |
