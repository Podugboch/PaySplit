# Reconciliation Strategy

PaySplit reconciles three independent things: payouts with the provider, salary deposits whose webhook was missed, and the ledger against itself. Reconciliation never invents money and never rewrites history.

## 1. Payout reconciliation

`payout.Service.ReconcilePayouts` (every `RECONCILIATION_INTERVAL`, default 5m, in `cmd/worker/main.go`):

- Loads nonterminal payment intents (`ListUnresolvedIntents`: `submitted`, `processing`, `unknown`) older than 2 minutes.
- Calls Paystack `GET /transfer/verify/{reference}` and applies only the authoritative answer: `success` settles, `failed` releases, `reversed` posts reversal entries.
- A failed lookup changes nothing: the intent stays `unknown` and the funds stay reserved.
- Legacy `processing` payouts without an intent are adopted (metadata only) and verified the same way.

## 2. Deposit reconciliation

`payout.Service.ReconcileDeposits` (`internal/payout/deposit_reconcile.go`, every `DEPOSIT_RECONCILE_INTERVAL`, default 10m):

- Lists successful transactions with the documented Paystack `GET /transaction` endpoint (`status=success`, `from`, `to`, `page`, `perPage`), starting from the persisted cursor in `reconciliation_cursors` (`paystack_deposits`). References are therefore not required in advance.
- **Attribution requires authoritative evidence.** Per Paystack's documented DVA charge object, a salary deposit must have `authorization.channel = dedicated_nuban` and a `receiver_bank_account_number` equal to an active PaySplit collection account. Email or `customer_code` alone is never sufficient: the same customer can make card payments or transfer to other accounts.
- Transactions without DVA attribution are ignored (ordinary payments). DVA transfers to unknown accounts, missing attribution, non-NGN currency or listing/verification mismatches are recorded as deduplicated discrepancies and never credited.
- Re-verifies every transaction with `GET /transaction/verify/{reference}` and checks status, amount, currency (NGN) and receiver consistency before crediting.
- Records the deposit through the existing `RecordDeposit` path, which is unique per `(provider, provider_reference)`; duplicates can never be credited twice, and the split engine runs exactly once per deposit.
- Advances the cursor only after a page is fully processed. A restart replays the window safely.
- Writes each run to `reconciliation_runs` (scanned, reconciled, discrepancies, status).

## 3. Ledger reconciliation

`ledger.Service.Reconcile` recomputes every account balance from immutable entries, checks global debit/credit equality and wallet projections. It is exposed read-only at `GET /v1/admin/ledger/reconciliation`. It detects drift; it never repairs it.

## 4. Discrepancies

`financial_discrepancies` is deduplicated on `(kind, entity, entity_id)`. Kinds currently produced:

- `unmatched_deposit`: a successful provider transaction with no active collection account.
- `verification_mismatch`: listing and verification disagree.
- `unsupported_currency`: non-NGN money.

Each new discrepancy logs one structured alert (`financial_discrepancy_detected`); repeats are suppressed by the unique key. Admins review via `GET /v1/admin/discrepancies` and record decisions with `POST /v1/admin/discrepancies/{id}/resolve`, which appends an immutable `discrepancy_events` row. Resolution never posts ledger entries: a compensating transaction would be a separate explicit, audited action.

## Known limitations

- Paystack has no documented per-virtual-account transaction listing, so matching relies on `customer_code` and our records.
- Reconciliation results are persisted but no external alerting channel is wired yet.
- Admin resolution is a review record; automated repair is intentionally not implemented.
