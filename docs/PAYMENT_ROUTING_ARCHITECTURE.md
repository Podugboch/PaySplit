# Payment Routing Architecture (Phase 6)

PaySplit V2 Phase 6 adds a provider-neutral, capability-aware routing
engine in `internal/payment/routing/` and wires it into the existing payout
lifecycle **without changing any Phase 1–5 financial invariant**:

- One canonical `payment_intent` per financial obligation (unchanged).
- Multiple sequential `payment_attempts` per intent (unchanged table,
  extended by migration `00007_payment_routing.sql`).
- The selected provider and attempt state are persisted **before** any
  external financial call (unchanged Phase 1 rule, now also covering the
  routing decision and funding reservation, in the same transaction).
- No database transaction is held open during network calls.
- Paystack remains the primary provider. Monnify remains the secondary
  provider and stays **disabled for real failover** until configured,
  sandbox-verified, funded and bank-mapped (see
  `AUTOMATIC_FAILOVER_POLICY.md`).

## Components

```
payout.Service (ProcessPayout)
  |
  |-- router disabled (default)  -> legacy single-provider path (unchanged)
  |
  |-- router enabled
        |
        v
  routing.Engine.Evaluate(ctx, Request, []Descriptor) -> Decision
        |   pure, concurrency-safe, clock-injectable, no DB, no network
        v
  payout tx (row locks + pg_advisory_xact_lock per provider):
        routing_decisions INSERT (immutable)
        payment_attempts INSERT (state=submitted, provider-specific ref)
        payment_intents created->submitted (guarded transition)
        provider_funding_reservations INSERT (when funding is known)
        payouts.provider := selected provider (projection only)
        |  COMMIT
        v
  exactly one InitiateTransfer on the SELECTED provider
        |
        +-- success           -> completePayout (settle once, reservation consumed)
        +-- failed (auth.)    -> mark attempt terminally failed (funds still
        |                        reserved) -> failover loop or failPayout
        +-- pre-submission rej-> attempt rejected_before_submission,
        |                        intent back to created -> loop / job retry
        +-- ambiguous         -> verify via SAME provider -> unknown if still
        |                        unresolved (funds reserved, NO failover)
        +-- processing / MFA  -> mark processing (NO failover)
```

Supporting pieces:

| Piece | Location |
|---|---|
| Engine, eligibility, failover policy, beneficiary modes, funding math | `internal/payment/routing/routing.go` |
| Persistence (decisions, snapshots, reservations, provider status, mappings) | `internal/payment/routing/repository.go` |
| Admin HTTP handlers | `internal/payment/routing/admin.go` |
| Payout integration (routed/anowned attempts, superseded-attempt webhook guard) | `internal/payout/routing.go`, `service.go` |
| Descriptor assembly (registry caps, breakers, health, config) | `internal/app/app.go` (`buildRoutingDescriptors`) |
| Migration | `migrations/00007_payment_routing.sql` |

## Request / Descriptor / Decision

A `routing.Request` carries **no account numbers, names or credentials**:
intent id, operation capability (`transfer_initiation`), amount, currency
(`NGN` only in this codebase), destination **bank code**, previous-attempt
facts, and boolean beneficiary facts (`HasRecipientCode`,
`HasExplicitDestination`, per-provider `VerifiedBankFor`).

A `routing.Descriptor` is per-provider operational fact, also secret-free:
registration, configuration, explicit enablement, admin-disable,
transfer enablement, verification, health, transfer-initiation circuit
state, capabilities, currencies, amount limits, bank-support knowledge,
authorization requirement, beneficiary mode and a funding snapshot.

A `routing.Decision` records original/selected provider, failover flag,
reason, failure classification, previous attempt state, funding decision,
per-provider eligibility evaluations and the decision timestamp. Decisions
are persisted in the immutable `routing_decisions` table.

## Eligibility (summary)

A provider is eligible only when **all** applicable gates pass; every
provider gets a stable reason code in the audit trail. Full rules:
`AUTOMATIC_FAILOVER_POLICY.md`. Headline gates for a failover target
(any non-primary pick): registered, configured, explicitly enabled,
not admin-disabled, transfers enabled, **verified**, capability present,
health not unavailable/unknown, circuit not open, supported currency and
amount, compatible authoritative bank, compatible beneficiary mode,
authorization satisfied, and **fresh verified funding** covering
amount + documented fee + buffer minus active reservations.

The primary provider keeps Phase 1–5 behaviour when its funding is
*unknown* or low (balances are fetched live from documented provider APIs): if its snapshot is
known and insufficient/stale it is blocked before submission; if unknown,
the provider itself remains the authoritative rejector. Unknown funding
**never** suffices for a secondary/failover pick.

## Ownership rules (the core safety property)

1. **Submitted is owned.** Once an attempt is submitted to a provider, the
   intent is owned by that provider forever. Reconciliation and webhooks
   for that intent resolve only through the owning provider's
   `TransferService` (payout service provider map). The engine refuses to
   move an owned attempt (`existing_attempt_owned`).
2. **Collection accounts are owned.** Virtual accounts keep their issuing
   provider permanently. Payout failover never redirects deposits and
   never reinterprets a Paystack account as Monnify. Collection-account
   redundancy is a separate, not-implemented workflow.
3. **Beneficiary handles are owned.** Paystack recipient codes require
   provider `paystack` and are never sent to Monnify. Monnify requires an
   explicit destination (account number + bank code + account name) and
   never receives a recipient code (`routing.PrepareDestination`).
4. **Failback moves nothing.** Recovery only influences *new* unsubmitted
   intents, after a continuous-health stable period (hysteresis).
   Previously submitted Monnify attempts keep reconciling via Monnify.

## Concurrency

- Payout + intent row locks (`FOR UPDATE`) serialize all actors for one
  intent, exactly as in Phase 1–5.
- `pg_advisory_xact_lock(hashtext('routing_funding:'||provider))` inside
  the attempt-creation transaction serializes funding reads/reservations
  per provider across workers and processes.
- Partial unique index `payment_attempts_one_active_uidx` guarantees at
  most one `submitted/processing/unknown` attempt per intent in the
  database itself.
- Partial unique index on active funding reservations per attempt.
- The engine itself is mutex-guarded and race-tested.

## Configuration

See `.env.example` (`ROUTING_*`, `MONNIFY_*`, `PAYSTACK_*` funding flags).
Automatic failover defaults **off**. Startup validation rejects unsafe
combinations (verification not required, sandbox-only + production,
out-of-range attempts). Flags can only *restrict* eligibility further;
no flag bypasses verification, funding, bank, circuit or health gates.

## Adding a future provider

1. Implement the gateway capability interfaces honestly (declare only
   documented capabilities).
2. Register it in `internal/app/app.go` with resilience wrapping.
3. Add a descriptor branch (beneficiary mode, currencies, sandbox flag,
   fee/buffer config) and a `Providers` map entry for transfers.
4. No changes to payout financial logic are required: attempts,
   decisions, reservations and reconciliation are provider-neutral.

## Remediation addendum — 2026-12-06

- **F3:** automatic cross-provider failover exists only for proven
  pre-submission rejections. Post-submission terminal failures fail the
  payout without resubmission; unrecognized provider outcomes are
  ambiguous and stay with the original provider. See
  AUTOMATIC_FAILOVER_POLICY.md (rewritten).
- **F4:** `Descriptor.Verified` derives from scoped immutable evidence
  (`provider_verification_evidence`, migration 00009), never from
  boolean flags alone.
- **F2:** verified beneficiary bank mappings are recorded by beneficiary
  management (per-provider bank list + name enquiry, migration 00008
  provenance) and consumed by the engine via `VerifiedBankFor`.
- **§6:** Monnify descriptors carry `RequiresAuthorization=true` with
  satisfaction from `MONNIFY_MFA_ENABLED`; known-but-stale funding now
  blocks the primary too; contradictory discrepancies block resubmission.

