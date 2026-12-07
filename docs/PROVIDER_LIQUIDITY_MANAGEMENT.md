# Provider Liquidity Management (Phase 6)

Providers hold independent balances. Paystack and Monnify balances are
never assumed to be shared, summed or interchangeable.

## What is implemented

| Concern | Implementation |
|---|---|
| Available balance | `provider_funding_snapshots.available_kobo` (latest per provider+currency) |
| Balance currency | `currency` column; engine requires match with the payout currency (`NGN`) |
| Last verified timestamp | `verified_at`; snapshots older than `ROUTING_FUNDING_FRESHNESS` (default 10m) are `stale` |
| Funding status | Unknown (no row / null balance) is a first-class state that blocks failover targets |
| Transfer fees | `fee_kobo` per snapshot, falling back to `PAYSTACK_TRANSFER_FEE_KOBO` / `MONNIFY_TRANSFER_FEE_KOBO` config (default 0 — PaySplit invents no undocumented fees) |
| Minimum buffers | `ROUTING_MIN_FUNDING_BUFFER_KOBO`, overridable per provider (`PAYSTACK_MIN_FUNDING_BUFFER_KOBO`, `MONNIFY_MIN_FUNDING_BUFFER_KOBO`) |
| Insufficient classification | Engine decision `insufficient` when `available − reserved < amount + fee + buffer` |
| Concurrent allocation | DB reservations + per-provider `pg_advisory_xact_lock` in the attempt transaction + partial unique index (one active reservation per attempt) |
| In-process allocation (mocks/tests) | `routing.FundingBook` (single-process only; never a substitute for DB reservations) |

## Where balances come from (and where they do not)

**Provider-verified vs operator-entered (Phase 5/6 completion).**
Snapshots carry a `source`. Only balances retrieved from the provider's
documented API (`source='provider_api'`: Monnify
`GET /api/v2/disbursements/wallet-balance`, Paystack `GET /balance`) are
`ProviderVerified` and may authorize automatic failover. Balances entered
through the admin endpoint are recorded as
`source='operator_manual:<admin_id>'`, are visible for operations, and
can block a provider (known-insufficient) — but can **never alone
authorize failover** (`funding_unverified_source`).

Descriptor assembly fetches provider balances through owner APIs with a
freshness-TTL cache (failures degrade to the stored snapshot or unknown,
never to invented values). PaySplit implements **no invented balance
endpoints**. With the Phase 5 code as originally shipped, production
funding state started as **unknown**:

- Unknown funding → provider ineligible **as a failover target** (strict).
- The primary provider with unknown funding keeps pre-Phase-6 behaviour
  (it is submitted to, and its own authoritative rejection — e.g.
  insufficient balance — is a terminal failure). If a known snapshot
  exists and is insufficient, the primary is blocked **before** submission.
  **Remediation (F7): a known-but-stale snapshot now also blocks the
  primary** (stale is blocking whenever a snapshot exists); unknown
  primary funding remains non-blocking only because no snapshot was
  ever taken.

Operators record authoritative observations with
`POST /v1/admin/routing/funding-snapshots` (admin only, audited by actor),
sourced from the provider dashboard or reconciliation exports. The
snapshot's `source` is stored. Freshness is enforced by TTL, so stale
operator data fails closed for failover targets.

Monnify sandbox credentials now exist and the wallet balance IS observed
live (read-only verified 2026-12-06). Monnify nevertheless remains
ineligible for real automatic failover today: disbursement approval is
pending, MFA is enabled (authorization gate), no transfer_initiation
verification evidence exists, and real failover/failback have never been
sandbox-exercised. Mock/integration tests seed snapshots directly.

## Reservation lifecycle

1. **Created** in the same transaction as the attempt, only when the
   selected provider has a known funding snapshot:
   `amount + fee` against that provider's balance.
2. **Consumed** when the attempt's intent reaches `succeeded`
   (provider executed the transfer).
3. **Released** when the attempt reaches `failed`/`reversed`, or is
   rejected before submission (circuit-open local refusal).
4. **Held** while the attempt is `submitted`/`processing`/`unknown` —
   deliberately conservative: ambiguous money keeps its allocation.

Reservation accounting: `reserved = Σ(amount+fee)` over **active**
reservations **plus consumed reservations created at/after the snapshot's
verified-at time**, per provider+currency, read **inside** the attempt
transaction after taking the per-provider advisory lock. Counting
consumed reservations against a point-in-time snapshot is essential:
a snapshot taken before a successful transfer does not yet reflect that
deduction, so freeing its reservation at consumption would double-spend
the same balance (a real intermittent failure caught in baseline
regression and fixed/tested via `TestRoutingConcurrentFundingAllocation`,
run repeatedly). Released reservations never count. Concurrent workers
therefore cannot allocate the same liquidity twice.

## Invariants

- Reservations never move user ledger funds; they are provider-liquidity
  allocations layered on top of the existing wallet reservation.
- PaySplit never initiates automatic cross-provider fund transfers,
  top-ups, or any real-money funding operation.
- A reservation is never released while its attempt outcome is ambiguous.
- Snapshot rows are append-only history; "latest" wins for routing.

## Remediation addendum — 2026-12-06

Freshness policy (normative): fresh+sufficient (provider-verified) =
eligible; stale (known, older than TTL) = blocked for **both** providers;
insufficient (known) = blocked for both; unknown = blocked for
secondaries, non-blocking only for the primary; operator-entered =
never authorizing (secondary: `funding_unverified_source`). This matches
`routing.CheckFunding` as remediated.

