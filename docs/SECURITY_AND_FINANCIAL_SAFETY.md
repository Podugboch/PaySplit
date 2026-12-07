# Security and Financial Safety

Date: 2026-12-07. Consolidates `KYC_SECURITY_ARCHITECTURE.md`,
`SECURITY_AUDIT_REPORT.md` (Phase 8), `AUTOMATIC_FAILOVER_POLICY.md`,
`PAYMENT_ROUTING_ARCHITECTURE.md`, `WORKER_RESILIENCE.md`, and
`WEBHOOK_RESILIENCE.md` into the single submission reference. The Phase 8
audit (OWASP-mapped, with test evidence) remains the evidence record;
this document is the model it audits.

> Note: the Phase 9 brief §8 was truncated in transmission after
> "Object ownership enforcement…". The remaining headings below complete
> the same consolidated model from the implemented controls; nothing here
> introduces new claims beyond the codebase and prior phase evidence.

## 1. Identity ownership verification

A BVN/NIN check alone proves only that an identity *exists*. PaySplit
awards money privileges only when the identity is proven to belong to the
account holder:

- Bytid's **authoritative record** must match the registered profile
  (first/last name, date of birth). A provider "verified" with no usable
  record fails closed — tier does not move.
- Demographic-only success ceilings at **Tier 1** for both BVN and NIN:
  the user can authenticate, but cannot provision collection accounts or
  receive payouts.
- **Tier ≥2 requires liveness-backed face matching** bound to the same
  account (BVN + face + liveness → Tier 3; NIN + face + liveness →
  Tier 2). Selfie-only face matches (`liveness: not_checked`) never
  exceed Tier 1.
- Collection provisioning additionally requires the supplied BVN/NIN's
  fingerprint to be verifiably bound to *this* user (`BoundIdentityOwner`
  check at provisioning time) — another user's identity, even a real
  one, cannot be attached to steal its account.

## 2. KYC fingerprint protection

- Each verified identity is stored as a **versioned HMAC-SHA256
  fingerprint** keyed by `KYC_IDENTITY_HMAC_KEY` (with
  `KYC_IDENTITY_HMAC_KEY_VERSION` and previous-key support for rotation).
  Unkeyed hashes are never used — a leaked fingerprint table is useless
  without the key, and cross-database correlation is impossible.
- Raw BVN/NIN values are **never stored or logged**: verifications keep
  masked identifiers (`MaskIdentifier`, last 4) and provider references.
- Uniqueness is enforced in-transaction: one identity ↔ one account.
  Concurrent claims for the same identity produce exactly one winner
  (race-tested). Identity *changes* require re-verification that respects
  the same binding; tiers are re-derived from DB state per request, so a
  compromised/demoted account loses privilege immediately regardless of
  token age.

## 3. Liveness session ownership

- Sessions are created only for the authenticated owner and carry that
  owner binding server-side; referencing another user's session is
  rejected (cross-user substitution tests).
- A passed session is **single-use**: it is claimed atomically at
  face-match submission, so concurrent replay succeeds exactly once and
  sequential replay is rejected — even under racing requests.
- Failed, expired, or not-passed sessions cannot upgrade tiers; the
  sandbox `simulate` endpoint is guarded to non-production environments
  so test outcomes can never be forged in production.
- Webhook-delivered liveness results finalize only sessions that are
  still pending, with constant-time HMAC verification and event dedupe.

## 4. Tier-based authorization

| Tier | Meaning | Can do |
|---|---|---|
| 0 | Unverified | Authenticate; view own profile/status only (payout limit 0) |
| 1 | Demographic BVN/NIN match | Authenticate; no provisioning, no payouts |
| 2 | NIN + face + liveness, or BVN ownership step | Provision collection account; payouts within Tier-2 limits |
| 3 | BVN + face + liveness | Full limits per `TIER_*` policy (Tier 3) |

Per-transaction and daily payout/deposit limits are enforced in the
payout service from server-side tier state — client-supplied tier/limit
fields are never trusted (strict decoding also rejects unknown fields).

## 5. JWT security

- Access tokens: short-lived JWTs with issuer/audience pinning and
  signing-secret strength validation (production config refuses weak
  secrets and non-https `BASE_URL`).
- Refresh tokens: opaque, peppered-hash storage, **rotation on every
  use, single-use** — replay of a spent token is rejected and treated as
  compromise signal. Password reset revokes all sessions.
- Role and KYC tier are **re-read from PostgreSQL per request**: a stolen
  or stale token cannot retain revoked privilege, and demotion is
  immediate. Tokens carry no money authority by themselves — every
  movement re-checks ownership, tier, balance, and idempotency in-tx.

## 6. Object ownership enforcement (BOLA defense)

Every user-owned resource (wallets, wallet transactions/statements/
receipts, beneficiaries, split rules/executions, payouts, schedules,
KYC records, virtual accounts) is queried with the authenticated user's
ID in the WHERE clause. Cross-user access returns **404** (existence is
not leaked via 403s). Phase 8 test: user B requesting user A's wallet and
its transactions receives 404 for both. Admin surfaces are grouped
behind `RequireRole("admin")` and additionally object-checked — the
admin health endpoint returns 403 to non-admins (tested).

## 7. Mass assignment and input abuse

Strict JSON decoding (`DisallowUnknownFields` behavior) rejects unknown
fields: smuggling `role: "admin"` at registration is refused with 400,
and at profile PATCH it never elevates (Phase 8 test). Global 1 MiB body
cap, bounded/clamped pagination, and per-endpoint validation (e.g.
amount > 0, exactly-11-digit identifiers, split totals ≤ 100%) close the
obvious input-abuse paths. SQL is fully parameterized (no string-built
queries in non-test code; injection spot-checks return 401/400, never
500).

## 8. Financial safety model

1. **Integer money.** All amounts are `int64` kobo; percentages are
   basis points with floor math. No floats touch the ledger.
2. **Double-entry, append-only.** Every movement posts balanced
   debit/credit entries in the same transaction as the business change;
   DB triggers block entry mutation (migration 00002). Reconciliation
   proves Σdebits = Σcredits and wallet balances continuously.
3. **Exactly-once semantics.** Idempotency keys on provisioning,
   execution, and retry; unique `(provider, provider_reference)` on
   deposits; canonical payment intents with per-attempt references;
   worker lease fencing. Duplicates — webhook redelivery, concurrent
   retries, racing workers, crash-restart — settle **once** (asserted by
   submission/settlement counts in tests, including real SIGKILL runs).
4. **Ambiguity is a protected state.** Timeout/lost-response/unknown
   provider outcomes leave the intent `unknown` with funds reserved.
   Only provider-verifiable evidence (verification endpoints, signed
   webhooks, reconciliation) advances it. Contradictory evidence blocks
   settlement and raises a discrepancy instead of guessing.
5. **No unauthorized debits.** PaySplit receives into dedicated accounts
   and pays out from provider liquidity; there is no code path that
   debits a user's external bank account.
6. **Split conservation.** Allocations + remainder ≡ deposit, for fixed,
   percentage, savings, and combined rules, including rounding-to-zero
   skips and over-allocation rejection (property-tested).

## 9. Failover and routing safety

- Automatic cross-provider failover is allowed **only** for proven
  pre-submission rejections (documented provider codes / gateway error
  kinds / circuit-open). Terminal post-submission failures — including a
  provider-reported `failed` that *executed* — never auto-resubmit.
- While awaiting authorization (Monnify MFA), processing, unknown, or
  contradictory, the intent stays with its original provider; manual
  retry is explicit and state-gated.
- Secondary selection additionally requires: scoped unexpired
  verification evidence (boolean admin flags alone never authorize),
  fresh provider-verified funding with buffer/fee headroom, verified
  per-provider beneficiary bank mapping, healthy provider + closed
  breaker, and satisfied authorization model (Monnify MFA must be
  confirmed disabled). Decisions/reservations persist before network
  calls; `ROUTING_AUTO_FAILOVER_ENABLED=false` by default.

## 10. Webhook security

HMAC verification (constant-time) for Paystack/Bytid, Monnify signature
handling, timestamp/replay windows where the provider supports them,
event-id dedupe, durable storage + async processing, and — for money —
authoritative re-verification and dedicated-account attribution before
crediting. Forged events are rejected before storage; duplicates credit
once. The known gap is operational, not cryptographic: sandbox Monnify
deliveries may be unsigned, so live acceptance waits for a public
`BASE_URL` (documented blocker B3).

## 11. Rate limiting and resource bounds

PostgreSQL fixed-window limiter shared across instances (per-IP on
auth/webhook surfaces, per-user on authenticated routes) — no instance
can be a soft target. Known trade-off: ~2× burst at window boundaries.
Plus: body-size caps, DB statement timeouts, bounded retries (read-only
provider calls only), per-job timeouts, circuit breakers, and pool
sizing guidance from the Phase 8 load test.

## 12. Secrets, logs, and data protection

- Secrets live only in `.env` (gitignored, untracked; checkpoints 0600
  outside the repo). Gitleaks over the repo tree: **0 findings**
  (Phase 8); the local `.env` intentionally triggers the scanner and is
  never printed, logged, or committed.
- Logs carry IDs, references, states, and latencies — never passwords,
  tokens, raw BVN/NIN, or provider keys. Profile/API responses omit
  password hashes (tested). Raw-event payloads for deposits are stored
  as received from providers (no identity documents are requested or
  stored by PaySplit).
- CORS is an exact-origin allow-list (credentials flag only for listed
  origins, never `*`); security headers: `nosniff`, frame-deny,
  `no-referrer`, `no-store`.

## 13. Auditability

Every authenticated request is audit-logged; verifications, routing
decisions, attempts, intent events, job events, discrepancies, and
alerts are persisted with actor/state/reason. An assessor can replay
any money movement: deposit → verification → ledger posting → split
execution → intent/attempts → settlement, all keyed by stable IDs.

## 14. Salary identification and provenance controls (Phase 10)

- **Credit ≠ distribution.** Verified incoming credits always post to the
  collection wallet; automatic distribution requires `salary_eligible`,
  which only the owner's deposit-specific confirmation can set. Paystack
  and Monnify do not provide authenticated payroll-purpose evidence, so
  confirmation-triggered distribution is owner-authorized routing, not
  fully autonomous identification.
- **Provenance accounting.** Every collection-wallet movement has a
  matching append-only provenance entry (identified / unconfirmed /
  deficit) updated in the same transaction. Counters are re-derived and
  reconciled; drift suspends automatic and scheduled paths (fail closed)
  and raises a critical ops alert. Manual execution still enforces bucket
  sufficiency under lock.
- **Reversal deficits.** A verified reversal posts a compensating ledger
  entry only up to available balance; consumed/externalised amounts become
  a visible deficit that suspends automation until an explicitly confirmed
  deposit covers it. Unverified reversal-like evidence raises an incident
  and debits nothing. Duplicate reversals are no-ops.
- **Global suspension.** `system_controls` holds the durable suspension
  flag (admin-only endpoint); per-instance config remains a fallback. Read
  errors fail closed. Crediting and manual owner execution continue.
  Admin health/status report the effective state.
- **Notifications.** Held, confirmed, reversed, schedule-skip and
  deficit-recovery messages are durable outbox rows deduplicated by key, so
  retries/replays never duplicate a notice.
- **Sender fingerprints.** Versioned HMAC-SHA256 (`SALARY_SENDER_HMAC_KEY`),
  previous-key rotation support, raw account numbers never stored or
  logged. The key set must be backed up with the database.
- **Residual:** cross-version payroll-source duplicate rows after rotation
  (B17), and the toolchain advisory set (B16) are registered release
  blockers, not concealed gaps.

## Residual risks (stated, not hidden)

Production liveness/face-match strength is Bytid-dependent; Monnify
disbursement/MFA acceptance is externally pending; single-PostgreSQL
availability bounds the whole system on free tiers; no external
penetration test has been performed. See `KNOWN_ISSUES_AND_BLOCKERS.md`.
