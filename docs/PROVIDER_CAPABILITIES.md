# Provider Capabilities

Capabilities are declared per adapter and validated by the registry. Paystack is the primary real provider; Monnify is the registered secondary (Phase 5, remediated 2026-12-06).

## Paystack (`internal/payment/paystack/adapter.go`)

| Capability | Supported | Backing documented API |
|---|---|---|
| `virtual_accounts` | yes | Create customer, Create dedicated virtual account |
| `virtual_account_verification` | yes | Fetch customer (`dedicated_account` object) |
| `bank_listing` | yes | List banks |
| `account_resolution` | yes | Resolve account number |
| `beneficiary_registration` | yes | Create transfer recipient |
| `transfer_initiation` | yes | Initiate transfer |
| `transfer_verification` | yes | Verify transfer |
| `transaction_listing` | yes | List transactions |
| `deposit_discovery` | yes | List + verify transactions |
| `webhook_verification` | yes | `x-paystack-signature` HMAC-SHA512 |
| `webhook_normalization` | yes | Paystack event envelope |
| `health_monitoring` | yes | Authenticated bank listing probe |

## Monnify (`internal/payment/monnify/adapter.go`)

| Capability | Supported | Backing documented API |
|---|---|---|
| `virtual_accounts` | yes | Create reserved account (BVN/NIN required) |
| `virtual_account_verification` | yes | Lookup by accountReference (`GetReservedAccount`); also used for ambiguous-provisioning recovery |
| `bank_listing` | yes (**real-sandbox verified read-only**) | Official API reference (developers.monnify.com) documents `GET /api/v1/banks` (Bearer) returning `{name, code, ussdTemplate, baseUssdCode, transferUssdTemplate}`. Implemented and verified against sandbox.monnify.com (374 entries, 2026-12-06). Routing eligibility still requires a verified per-beneficiary mapping, not the raw listing. |
| `account_resolution` | yes | Validate bank account |
| `beneficiary_registration` | no | No recipient-token concept |
| `transfer_initiation` | yes | Single disbursement (source account + destination details) |
| `transfer_verification` | yes | Single transfer summary |
| `transaction_listing` | yes | Reserved account transactions |
| `deposit_discovery` | yes | Reserved account listing + transaction query |
| `webhook_verification` | yes | `monnify-signature` HMAC-SHA512 |
| `webhook_normalization` | yes | `eventType`/`eventData` envelope |
| `health_monitoring` | yes | Authenticated login probe |

Monnify is the secondary provider and is registered only when credentials are configured. Paystack remains the default. Automatic rerouting exists ONLY for proven pre-submission rejections and only through every eligibility gate (F3/F4).

## Phase 6 routing additions

Routing (in `internal/payment/routing/`) consumes the capability matrix above; it adds no provider capabilities and invents none:

- **Paystack** — beneficiary mode `recipient_code` (registered recipient required; bank pair proven at registration and recorded as a verified mapping). Balance retrieval IS wired (`GET /balance` via `FetchBalances`, live in routing descriptors).
- **Monnify** — beneficiary mode `explicit_destination` (no recipient-token concept exists). Bank listing is implemented and sandbox-verified read-only; routing requires a per-beneficiary verified bank mapping (`beneficiary_provider_mappings`) recorded through beneficiary management using Monnify's own bank list + name enquiry (F2 workflow) before Monnify can be eligible for that payout. Balance retrieval (`GET /api/v2/disbursements/wallet-balance?accountNumber=…`) is implemented and wired live into routing descriptors; see `PROVIDER_LIQUIDITY_MANAGEMENT.md`. While `MONNIFY_MFA_ENABLED=true` (default), Monnify also fails the authorization gate for unattended payouts.
- Disbursement webhook event names are resolved from official docs: `SUCCESSFUL_DISBURSEMENT`, `FAILED_DISBURSEMENT`, `REVERSED_DISBURSEMENT` (collections: `SUCCESSFUL_TRANSACTION`). Monnify MFA is enabled by default (sandbox + live): transfers return `PENDING_AUTHORIZATION` and require OTP authorization — PaySplit never submits OTPs or bypasses this; it polls status.
- `transfer_initiation` circuit state and cached health feed eligibility, but a healthy probe never substitutes for capability, verification, funding or bank gates.
- Monnify **MFA/authorization** arrives as a nonterminal transfer status (`PENDING_AUTHORIZATION` → canonical `processing`); routing treats it as never-failover evidence and never bypasses it.
- Real Monnify automatic failover remains blocked on sandbox credentials + verification + funding + bank mapping (Phase 5 sandbox report). Mock providers exercise the full path in tests only.

## Bytid (KYC, separate domain)

Bytid is not a payment provider and is intentionally not registered in the payment gateway. It stays in `internal/kyc` with its own `Provider` interface, HMAC-SHA256 webhook verification and retry/backoff client.

## Test-only fake (`internal/payment/gateway/gatewaytest`)

The fake provider supports every capability in memory. It exists strictly for automated tests (registry dispatch, unsupported capability behavior, contract compliance) and is **not** a real secondary payment integration.

## Capability matrix rules

- A provider that lacks a capability returns `gateway.ErrUnsupportedCapability` from the registry accessor; callers must handle it explicitly.
- Provider-specific transaction references are owned by their provider (`Registry.Ownership`); they are never assumed portable between providers.
- Existing virtual bank accounts remain associated with the provider that issued them. Alternative collection accounts would have to be explicitly provisioned and communicated to the user.

## Remediation addendum — 2026-12-06

Post-submission automatic failover is **disabled** for both providers:
a provider-reported `failed` status or HTTP rejection after submission
never triggers a second-provider submission (no provider non-execution
guarantee is in evidence). Failures classify by documented provider
response codes; unrecognized outcomes are ambiguous and stay with the
original provider. Provider verification for routing derives from scoped
evidence records (`provider_verification_evidence`), never from boolean
flags alone. Details: AUTOMATIC_FAILOVER_POLICY.md,
PHASE_5_6_REMEDIATION_REPORT.md.

