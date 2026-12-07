# Secondary Provider Sandbox Test Report

Status: **BLOCKED** - no Monnify sandbox credentials are configured in `.env` (`MONNIFY_API_KEY`, `MONNIFY_SECRET_KEY`, `MONNIFY_CONTRACT_CODE` are not set; only their presence was checked, no values were read or printed).

No request was sent to Monnify. No real-money transaction was attempted. Nothing in this report is a sandbox result.

## Capability classification

| Capability | Classification |
|---|---|
| API authentication | Sandbox test blocked (no credentials) |
| Token acquisition/expiration | Mock tested only |
| Provider health check | Mock tested only |
| Bank listing | Unsupported (no documented endpoint path in official SDKs) |
| Bank account resolution | Mock tested only |
| Reserved account creation | Sandbox test blocked (credentials + approved identity data) |
| Reserved account verification | Sandbox test blocked |
| Simulated account deposits | Sandbox test blocked |
| Transaction listing | Mock tested only |
| Transaction verification | Mock tested only |
| Deposit reconciliation | Mock tested only |
| Transfer initiation | Sandbox test blocked (credentials, disbursement approval, MFA) |
| Transfer status verification | Mock tested only |
| Pending authorization handling | Mock tested only (`PENDING_AUTHORIZATION` → processing) |
| Duplicate reference protection | Mock tested only |
| Provider funding checks | Sandbox test blocked |
| Webhook signature (HMAC-SHA512) | Documentation verified via official SDKs; mock tested only |
| Webhook delivery | Sandbox test blocked (Monnify does not sign sandbox webhooks) |

## Mocked evidence (not sandbox)

`internal/payment/monnify/adapter_test.go` and `tests/monnify_test.go` pass:

- Authentication and token caching; invalid credentials classified as authentication errors.
- Account resolution; explicit unsupported bank listing.
- Reserved account requires BVN/NIN; provisioning returns a provider account.
- Transfer amount 12345 kobo → 123.45 naira exactly; destination required.
- Status normalization (`SUCCESS`/`COMPLETED` success, `FAILED`/`EXPIRED` failed, `REVERSED` reversed, `PENDING_AUTHORIZATION`/`PENDING`/`IN_PROGRESS` processing, unknown preserved as raw).
- Dropped transfer response is ambiguous.
- Rate limit with Retry-After.
- Webhook signature accepts valid HMAC-SHA512 only.
- Unsigned webhook rejected by default, accepted only in opt-in sandbox, always rejected in production.
- Deposit webhook delivered twice → one deposit and one credit.
- Unknown reserved account → discrepancy, no credit.
- Amount mismatch → no credit.

## Required to unblock

Add to `.env` (never commit):

```
MONNIFY_API_KEY=<sandbox api key>
MONNIFY_SECRET_KEY=<sandbox secret key>
MONNIFY_CONTRACT_CODE=<sandbox contract code>
MONNIFY_BASE_URL=https://sandbox.monnify.com
MONNIFY_SOURCE_ACCOUNT_NUMBER=<sandbox wallet account>   # only for transfers
```

Plus: Monnify disbursement enablement/approval, a decision on MFA (`PENDING_AUTHORIZATION`), and approved sandbox identity data for reserved-account creation (never a real customer's BVN/NIN).

---

## Addendum — 2026-12-06 (Phase 5 completion session)

Overall status: **PARTIALLY VERIFIED** — credentials configured by the account owner; disbursement approval **PENDING** with Monnify. No live transactions; MFA remains enabled and untouched.

### Real sandbox evidence (sanitized; no credentials, account numbers or balances recorded)

| Check | Result |
|---|---|
| `POST /api/v1/auth/login` | HTTP 200, token obtained |
| `GET /api/v1/banks` | HTTP 200, 374 entries, code `058` present |
| `GET /api/v2/disbursements/wallet-balance?accountNumber=…` | HTTP 200, `availableBalance` present and positive, currency field absent in sandbox response (client defaults NGN) |
| `POST /api/v2/bank-transfer/reserved-accounts` (no BVN sent) | HTTP 200, `status=ACTIVE`, 2 issued accounts under `accounts[]` |
| `GET /api/v2/bank-transfer/reserved-accounts/{ref}` | HTTP 200, ACTIVE, `accounts[]` shape — client parser fixed to this shape (was top-level; would have returned empty account number) |
| `GET …/reserved-accounts/transactions` | HTTP 200, empty list for a fresh account |
| `GET /api/v1/disbursements/account/validate` | **Deprecated** (official changelog 2026-07-02 → v2). Client migrated to `/api/v2/disbursements/account/validate` |
| `GET /api/v2/disbursements/account/validate` (doc-example acct + sandbox-issued acct) | HTTP 404 “Invalid account details supplied” for both — sandbox resolution **blocked** pending a Monnify-approved resolvable test account |
| Disbursement enablement | Dashboard toggle submitted by owner; status **Pending Approval** — transfers not yet testable |

### Updated classification

| Capability | Classification |
|---|---|
| API authentication | **Real sandbox verified** |
| Provider health check (login probe) | **Real sandbox verified** |
| Bank listing (`GET /api/v1/banks`) | **Real sandbox verified** |
| Provider balance (`wallet-balance`) | **Real sandbox verified** (existence/positivity; amount not recorded) |
| Reserved account creation/verification | **Real sandbox verified** (creation accepted without BVN in sandbox for general accounts; our client still requires BVN/NIN — conservative discrepancy noted) |
| Transaction listing (reserved account) | **Real sandbox verified** (empty-list case) |
| Transaction verification / deposit discovery with funds | Mock-tested only (needs a funded sandbox deposit) |
| Bank account resolution | **Failed in sandbox / Blocked** (v2 endpoint reachable; sandbox rejects all probed accounts) |
| Simulated salary deposits + attribution + splitting via Monnify | Blocked (needs funded deposit into a PaySplit-owned reserved account + a user collection mapping) |
| Transfer initiation / verification | Blocked (disbursement approval pending; MFA kept enabled) |
| Pending MFA authorization | Mock-tested only (adapter maps `PENDING_AUTHORIZATION` → processing; never bypassed) |
| Duplicate reference protection | Mock-tested only |
| Insufficient funding handling | Mock-tested only (D04 documented) |
| Webhook authentication | Mock-tested only (sandbox deliveries are unsigned by design) |
| Webhook delivery | Blocked (needs a publicly reachable URL configured in the dashboard) |
| Reconciliation | Mock-tested only |

Paystack (test key, same session, read-only): authentication ✅, `GET /balance` ✅ (NGN entry), `GET /bank` ✅ (299 entries), account resolution with a placeholder account correctly 422 — real-sandbox verified for the first three; transfers/deposits still to verify with approved sandbox data.

### Process-level crash testing (actual, not simulated)

`PAYSplit_PROCESS_CRASH_TEST=1 go test ./tests/ -run TestProcessCrashRecovery -v -count=1` — **PASS** (~90s). Real `api`/`worker` binaries built and run as OS subprocesses against real PostgreSQL with fake provider HTTP servers: worker SIGKILLed mid-transfer (intent persisted `submitted`, provider had recorded the transfer) → restarted worker reclaimed the job after lease expiry, verified via the original provider, settled exactly once, provider submissions = 1. Second scenario SIGKILLed at job claim → restart completed with exactly one submission per payout overall and a balanced ledger. This is distinct from the persisted-state simulations in `tests/routing_test.go`.

---

## Remediation addendum — 2026-12-06 (post-audit)

Read-only sandbox evidence rechecked in this session (no mutating
operations performed): Monnify login HTTP 200, bank list HTTP 200
(374 entries), wallet-balance HTTP 200 (positive); Paystack balance and
bank list HTTP 200 (299 banks). Amounts not recorded.

Code changes since the addendum above (mock/integration-tested only;
**none of this is new sandbox evidence**): F3 failover classification by
documented codes with post-submission failover disabled; F1 complete
app-level Monnify collection workflow (transient BVN/NIN, persisted
`provider_account_reference`, ambiguous-provisioning recovery); F2
beneficiary mapping workflow (Monnify bank list + name enquiry at
beneficiary creation/update); F4 evidence-based verification.

Still blocked externally, unchanged: Monnify disbursement approval
(PENDING), Monnify-approved resolvable test account for name enquiry,
approved sandbox identity data for a REAL sandbox provisioning test,
funded sandbox deposit, real signed webhook delivery (needs public URL;
sandbox deliveries are unsigned), MFA exercise, Paystack sandbox
transfer/resolution positives, and any controlled failover/failback.
No financial sandbox operation will be initiated without explicit owner
approval. See docs/PHASE_5_6_OUTSTANDING_TASKS.md.

## Addendum — 2026-12-06 (later session, disbursement still pending)

Owner confirmed disbursement approval is still pending. No bypass
attempted; MFA untouched. Read-only rechecks this session: Monnify
login HTTP 200; Monnify v2 name enquiry (documented example account)
HTTP 404 "Invalid account details supplied" — blocker persists;
Paystack invalid-account resolution HTTP 422 "Could not resolve
account name" (endpoint + auth verified; positive resolution still
needs a resolvable account); Paystack bank list HTTP 200 (299).
No accounts created, no deposits, no transfers in this session.
Code-side progress independent of approval: manual-retry contradiction
gate and Monnify per-account deposit discovery in reconciliation
(mock-tested; see PHASE_5_6_REMEDIATION_REPORT.md follow-up addendum).


## Addendum — 2026-12-06 (real reserved-account provisioning via PaySplit)

Exactly one Monnify sandbox reserved account was created through the
PaySplit API (`POST /v1/payments/virtual-account`, Tier-3 account,
identity-bound BVN supplied locally by the owner; sandbox host +
test keys confirmed; MFA enabled; failover disabled):

- Provisioning: HTTP 201, `provider=monnify`, `status=active`,
  provider account reference persisted, account number ending `8604`.
- DB verification: exactly **1** virtual account for the user;
  `provider_account_reference` present; a verified KYC fingerprint row
  for the user exists with `created_at` **before** the provisioned
  account (binding validated before the provider call, by code order in
  `payment.Setup`).
- Independent Monnify read-back (sandbox GET
  `/api/v2/bank-transfer/reserved-accounts/{accountReference}`):
  HTTP 200, `status=ACTIVE`, 2 issued accounts under the reference,
  the persisted account number (…8604) is among them and its bank name
  matches the DB row.
- No deposits, transfers or payouts were initiated. Duplicate-request
  behaviour (same/new idempotency keys) is exercised next and recorded
  in a follow-up addendum.

## Addendum — 2026-12-06 (duplicate provisioning protection, real sandbox)

Owner-executed duplicate tests against the dev API (same Tier-3 account):

- Same idempotency key replay: HTTP 201 with
  `Idempotency-Replayed: true`, same account id/number.
- New idempotency key: HTTP 201, same account id/number
  (existing-account return in `payment.Setup`).
- Backend logs: initial creation ~4.5s (provider call) vs duplicate
  calls ~0.9s each (no provider creation call).
- DB: exactly **1** virtual account for the user.
- Monnify direct read-back (GET by reference): account set unchanged
  (2 issued accounts, …4182/…8604 — the persisted …8604 included,
  bank matches); reserved-account transaction list: 0 entries
  (pre-deposit baseline).

No deposits, transfers or payouts were initiated. MFA remains enabled;
automatic failover remains disabled.

## Addendum — 2026-12-06 (simulator access blocker)

The approved ₦1,000 simulated deposit could not be initiated: the
official Monnify Payment Simulator
(`https://websim.sdk.monnify.com/?#/bankingapp`, the documented facility
for sandbox reserved-account payments — developers.monnify.com/docs/
collections/recurring-payments/reserved-accounts) returns **HTTP 403
(Cloudflare)** from both the owner's browser and this server, as does
`app.monnify.com/login` from this server. No bypass was attempted.

Alternatives verified against official documentation:
- No server-side simulation API for incoming reserved-account payments
  exists in the Monnify API reference (only the simulator UI completes
  sandbox test payments; card/checkout test flows create checkout
  transactions, not reserved-account transfers, and are not equivalent).
- `sandbox.sdk.monnify.com` (hosted checkout) returns HTTP 200 but
  completing a customer payment there still requires the blocked
  banking-app simulator for bank transfers / test cards for card
  checkouts — not a reserved-account salary deposit.
- The Monnify dashboard has a Simulator tab under its developer section
  (documented for offline-product testing); whether it can simulate an
  incoming reserved-account transfer is being checked read-only by the
  owner. Monnify support (support.monnify.com) can also be asked about
  the simulator 403.

Status: simulated ₦1,000 deposit **BLOCKED BY EXTERNAL REQUIREMENT**
(simulator access). No deposit was fabricated; DB/manual credits were
not used. All other Phase 5/6 automated + read-only sandbox evidence
stands as recorded; the deposit-dependent acceptance items (real
attribution/wallet/ledger/receipt on a real sandbox transaction,
live webhook delivery) remain pending simulator access or support resolution.
