# Secondary Payment Provider Evaluation

Date: 2026-12-06. Sources: official developer documentation only. No provider account was registered and no request was made to either provider from this environment.

## Candidates

1. **Flutterwave**
2. **Monnify**

The instruction was to prefer Flutterwave when its documented sandbox capabilities satisfy PaySplit's requirements, otherwise evaluate Monnify.

## Access to documentation

| Provider | Official docs | Reachable from the audit environment |
|---|---|---|
| Monnify | https://developers.monnify.com/docs and https://developers.monnify.com/api | Yes, verified |
| Flutterwave | https://developer.flutterwave.com (all attempted URLs returned 404/blocked) | **No** |

Because Flutterwave's current documentation could not be retrieved, its capabilities **cannot be verified**. Per the "never invent provider capabilities" rule, Flutterwave is not claimed to support or lack anything here. It is marked **unverified** and cannot be recommended on evidence.

## Monnify evaluation (verified from official docs)

### Account and sandbox

- Merchant account: sign up at https://app.monnify.com (docs: Collections Quickstart).
- Credentials: API Key, Secret Key and Contract Code from the dashboard ("Developers > API Keys & Contracts", "Settings > Contracts").
- Sandbox base URL: `https://sandbox.monnify.com`; live: `https://api.monnify.com` (Quickstart).
- Sandbox payments on reserved accounts are completed with the Monnify Payment simulator (https://websim.sdk.monnify.com/); real transactions are not supported in sandbox (Reserved Accounts doc).

### Authentication

All API calls use a Bearer token obtained by Base64-encoding `apiKey:secretKey` and calling the login endpoint; tokens expire after one hour (Quickstart, Path B). PaySplit's adapter would cache and refresh the token.

### Capabilities relevant to PaySplit

| Requirement | Monnify support (documented) | Notes |
|---|---|---|
| Reserved / virtual accounts | Yes | "Customer Reserved Account" API; dedicated account per customer |
| Salary collection | Yes | Payments to a reserved account are associated with that customer |
| BVN/NIN for reserved account | Required | The customer's BVN or NIN must be supplied |
| Duplicate reserved accounts | Prevented | One active reserved account per customer email/reference; documented errors |
| Bank directory | Documented as "Get Banks API" but endpoint path unverified | No bank-list path exists in Monnify's official Go/Node.js SDKs; the interactive API reference was not machine-readable |
| Bank account resolution | Yes | "Name Enquiry API"; returned name must be sent as `destinationAccountName` |
| Beneficiary registration | Not a separate concept | Transfers go directly to bank account details; no recipient-token abstraction |
| Transfers (payouts) | Yes | Single Transfer API; disbursements must be requested/enabled on the account |
| Transfer status | Yes | Single Transfer Status API by reference |
| Transfer listing | Yes | List all single transfers, paginated |
| Transaction listing / verification | Yes | Collections management docs (Verify Transactions, Reconciliation) |
| Webhooks | Yes | `monnify-signature` HMAC-SHA512 over the raw body with the client secret (confirmed in official Go/Node/Python SDKs and the official webhook sample); **only sent in production**, not sandbox |
| Webhook events | Yes | Successful collection, successful/failed/reversed disbursement, wallet activity, and more |
| Wallet balance | Yes | Wallet Balance API (disbursement funding is separate from collections) |
| Idempotency | Partial | Unique transfer reference enforced (error D05 "reference already used"); duplicate-amount protection within 2 minutes (D07) |
| Rate limits | Not specified in the pages read | Must be treated as unknown until verified in the dashboard |

### Operational requirements and restrictions

- Disbursements are **disabled by default** and require an enablement request reviewed by Monnify (Single Transfers doc).
- Live disbursements require **static IP whitelisting**; non-whitelisted IPs get error D06.
- **MFA/OTP is enabled by default** in sandbox and live; transfers return `PENDING_AUTHORIZATION` until authorised, or MFA can be disabled by emailing Monnify support. This affects automated payout flows and must be resolved before production.
- Transfer statuses include `PENDING`, `PENDING_AUTHORIZATION`, `IN_PROGRESS`, `SUCCESS`/`COMPLETED`, `FAILED`, `REVERSED`, `EXPIRED` (status reference table).
- Provider funding is separate: the disbursement wallet must hold funds (error D04 "Insufficient wallet balance"). Money collected through Paystack is not available for Monnify disbursement.
- Sandbox wallet funding and sandbox disbursement behaviour are not fully documented in the pages read: **requires dashboard confirmation**.

### Monnify limitations for PaySplit

- Reserved accounts require customer BVN/NIN (PaySplit already handles KYC data, but this adds a data dependency).
- No recipient-code abstraction: beneficiary registration would be an unsupported capability (explicit error), with transfers using raw account details.
- Sandbox webhooks are unsigned: webhook verification would only be testable in production-like mode, or sandbox deliveries must be accepted by a documented alternative (IP whitelist) and marked as such.
- MFA and disbursement approval are account-level blockers for automated payouts.

## Flutterwave evaluation

| Item | Status |
|---|---|
| Virtual accounts | Unverified |
| Bank resolution | Unverified |
| Transfers | Unverified |
| Webhooks | Unverified |
| Sandbox | Unverified |

Official docs could not be fetched from this environment. The recommendation therefore cannot rest on Flutterwave evidence. If Flutterwave's docs are accessible from your network, they can be re-evaluated before approval.

## Recommendation

**Monnify** is the only candidate whose current capabilities can be verified from official documentation, and it covers PaySplit's core needs (reserved collection accounts, bank directory, name enquiry, transfers with status/listing, signed webhooks in production).

It is **not a drop-in replacement** for Paystack: no recipient-code abstraction, BVN/NIN required for reserved accounts, unsigned sandbox webhooks, MFA and disbursement approval requirements.

## Approval requested

Before implementing the adapter I need:

1. **Your approval of Monnify** as the secondary provider (or a decision to wait until Flutterwave docs can be verified).
2. **Sandbox credentials** from your Monnify account: `MONNIFY_API_KEY`, `MONNIFY_SECRET_KEY`, `MONNIFY_CONTRACT_CODE` (set in your `.env`; I will only add placeholders to `.env.example`).
3. Confirmation of how you want the MFA requirement handled for payouts (disable via Monnify support, or model `PENDING_AUTHORIZATION` as a processing state).

No adapter code will be written until you approve.
