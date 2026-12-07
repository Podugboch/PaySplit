# Secondary Provider Configuration (Monnify)

Monnify stays disabled unless all required credentials are present. Paystack remains the default provider.

## Required variables

| Variable | Required | Description |
|---|---|---|
| `MONNIFY_API_KEY` | yes | Sandbox API key from the Monnify dashboard |
| `MONNIFY_SECRET_KEY` | yes | Sandbox secret key (also the webhook signing secret) |
| `MONNIFY_CONTRACT_CODE` | yes | Contract code (Settings > Contracts) |
| `MONNIFY_BASE_URL` | no | Defaults to `https://sandbox.monnify.com`; production is `https://api.monnify.com` |
| `MONNIFY_SOURCE_ACCOUNT_NUMBER` | for transfers | Merchant wallet/account that funds disbursements |
| `MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS` | no | Default `false`; sandbox only, rejected in production |
| `PAYMENT_PROVIDER` | no | Default `paystack`; leave unchanged to keep Paystack primary |

Add placeholders only to `.env.example`. Put real values in your local `.env` (never committed).

## How to obtain sandbox credentials

1. Create an account at https://app.monnify.com/create-account.
2. In the dashboard open **Developers > API Keys & Contracts** for the API key and secret key.
3. Open **Settings > Contracts** for the contract code.
4. For transfers, enable disbursements under **Settings > Preferences** (requires Monnify approval) and note the wallet source account number.
5. Configure the webhook URL in **Developers > Webhook URLs**.

## Startup validation

- `PAYMENT_PROVIDER=monnify` without credentials fails startup with a clear error.
- In production, a sandbox base URL or unsigned-webhook allowance is rejected.
- Missing credentials leave Monnify unregistered; Paystack continues to work.

## Sandbox vs production

- Sandbox: `https://sandbox.monnify.com`, test keys, simulator for payments.
- Production: `https://api.monnify.com`, live keys, signed webhooks (mandatory).

No credentials were provided during implementation, so no real sandbox call has been made.
