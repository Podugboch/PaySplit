# Secondary Provider Integration: Monnify

Monnify is registered as PaySplit's secondary payment provider. Paystack remains primary and default. There is no automatic failover (Phase 6).

## Implementation

| File | Role |
|---|---|
| `internal/payment/monnify/client.go` | HTTP client, token cache, exact kobo/naira conversion, documented endpoints |
| `internal/payment/monnify/adapter.go` | Gateway interfaces, status normalization, webhook verification/normalization |
| `internal/payment/monnify/adapter_test.go` | Mocked adapter suite |
| `internal/webhook/monnify.go` | Durable webhook ingestion and asynchronous processing |
| `internal/app/app.go` | Conditional registration and webhook job wiring |
| `migrations/00006_multi_provider.sql` | Provider account reference on collection accounts |

## Source of endpoint truth

The Monnify API reference is interactive and was not machine-readable from this environment. Endpoint paths were taken from Monnify's **official Go wrapper** (`github.com/Monnify/Monnify-Go-Wrapper`, MIT, maintained by Monnify) and cross-checked with the official docs at developers.monnify.com. Only paths present there are used:

- `POST /api/v1/auth/login`
- `POST /api/v2/bank-transfer/reserved-accounts`
- `GET /api/v2/bank-transfer/reserved-accounts/{accountReference}`
- `GET /api/v1/bank-transfer/reserved-accounts/transactions?accountReference=&page=&size=`
- `POST /api/v2/disbursements/single`
- `GET /api/v2/disbursements/single/summary?reference=`
- `GET /api/v2/disbursements/single/transactions?pageSize=&pageNo=`
- `GET /api/v1/disbursements/account/validate?accountNumber=&bankCode=`
- `GET /api/v2/merchant/transactions/query?paymentReference=`
- `GET /api/v2/transactions/{transactionReference}`

## Gateway capabilities

| Capability | Supported | Notes |
|---|---|---|
| Virtual account provisioning | yes | Requires BVN or NIN (forwarded transiently, never stored) |
| Virtual account verification | yes | `GetVirtualAccount` by accountReference (added in remediation; also used to recover ambiguous provisioning by deterministic reference) |
| Bank listing | yes | Documented `GET /api/v1/banks` (Bearer) implemented in `client.go` and sandbox-verified read-only (374 entries, 2026-12-06). Routing eligibility still requires a verified per-beneficiary mapping, not the raw listing. |
| Account resolution | yes | Name enquiry |
| Beneficiary registration | no | Monnify has no recipient-token concept; explicit unsupported |
| Transfer initiation | yes | Requires destination details and `MONNIFY_SOURCE_ACCOUNT_NUMBER` |
| Transfer verification | yes | By reference |
| Transaction listing | yes | Per reserved account reference |
| Deposit verification | yes | By payment reference |
| Webhook verification | yes | HMAC-SHA512, `Monnify-Signature` |
| Webhook normalization | yes | Raw type preserved |
| Health monitoring | yes | Authenticated login probe |

## Financial safety

- `PENDING_AUTHORIZATION`, `PENDING`, `IN_PROGRESS` map to nonterminal `processing`; funds stay reserved. Only `SUCCESS`/`COMPLETED` settle, `FAILED`/`EXPIRED` release, `REVERSED` reverses.
- Ambiguous outcomes (timeouts, 5xx, dropped connections) are never failures; the Phase 1 intent state machine keeps them `unknown` with funds reserved.
- Transfer initiation is a financial write and is never retried by the resilience layer.
- Deposits are credited only after verification and reserved-account attribution; mismatch or missing attribution is quarantined as a discrepancy.
- Monnify disbursements are funded by the Monnify wallet, never by Paystack collections.
- Existing Paystack accounts and references stay associated with Paystack.

## Webhooks

- Endpoint: `POST /v1/webhooks/monnify` (mounted only when Monnify is configured).
- Signature: **HMAC-SHA512** of the raw body keyed with the **client secret** (`MONNIFY_SECRET_KEY`), hex-encoded, header **`monnify-signature`** (case-insensitive lookup).
- This is now verified against Monnify's official Go, Node.js and Python SDKs and the official `monnify-sample-webhook-nodejs` sample, all of which compute `HMAC-SHA512(secret, body)`. The docs page contains an inaccurate sentence describing "SHA-512(secret + body)"; the implementation follows the official SDKs and the explicit HMAC security note.
- The signed payload is the **raw request body**. Re-serialized JSON must not be used for verification.
- Monnify does not send the header for sandbox deliveries; unsigned sandbox acceptance is opt-in and never allowed in production.
- Sandbox deliveries are unsigned. `MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS=true` is required to accept them and is rejected in production.
- Events are persisted with their raw payload and processed asynchronously by fenced jobs; duplicates are deduplicated on `(provider, event_id)`.

## Known limitations

- Monnify reserved accounts require a customer BVN/NIN; PaySplit forwards it but does not persist it.
- Bank listing: implemented from the official API reference (`GET /api/v1/banks`) and sandbox-verified read-only. It does not by itself make Monnify eligible for payouts — routing requires a verified beneficiary mapping (recorded at beneficiary creation/update via Monnify's own bank list + name enquiry, F2).
- Event names: `SUCCESSFUL_TRANSACTION` and `MANDATE_UPDATE` are verified in official documentation. The other event-type strings (successful/failed/reversed disbursement, refunds, settlement) are only documented as categories, so they are **documentation unverified**; normalization is defensive and every transfer outcome is re-verified with the transfer status API before affecting funds.
- Routing: Monnify may be selected automatically ONLY on proven pre-submission rejection of the primary (or pre-submission reroute), and only when every gate passes — evidence-based verification (F4), fresh provider-verified funding, verified bank mapping (F2), MFA state (`MONNIFY_MFA_ENABLED=false` only after Monnify confirms disability), health and circuit. Post-submission failures NEVER fail over automatically (F3).

## Remediation addendum — 2026-12-06 (F1 collection workflow)

- The application-level Monnify collection workflow is now complete:
  `POST /v1/payments/virtual-account` for a KYC-verified (tier >= 1) user
  accepts `identity_type` (bvn|nin) + `identity_number`, forwards it
  transiently to Monnify (never stored/logged by PaySplit — KYC records
  store only masked identifiers), persists the returned
  `provider_account_reference`, and deposit attribution uses it
  authoritatively. Missing/invalid identity returns 400
  `identity_required`; pre-KYC users get 403. Ambiguous creation outcomes
  recover by deterministic reference lookup (no duplicate accounts).
  Proven end-to-end (mock provider) by `tests/f1_monnify_collection_test.go`.
  Real-sandbox deposit/transfer verification remains blocked on external
  requirements (see SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md).
- Endpoint list additions: `GET /api/v1/banks`,
  `GET /api/v2/disbursements/wallet-balance?accountNumber=...`,
  `GET /api/v2/bank-transfer/reserved-accounts/{accountReference}` (verification),
  name enquiry migrated to `GET /api/v2/disbursements/account/validate`
  (v1 deprecated by Monnify 2026-07-02).

