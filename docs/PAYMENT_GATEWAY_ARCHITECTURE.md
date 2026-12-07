# Payment Gateway Architecture

PaySplit V2 depends on provider-neutral interfaces in `internal/payment/gateway`. Paystack is the default and primary provider; Monnify is the registered secondary provider (Phase 5). Provider HTTP details live in `internal/payment/paystack` and `internal/payment/monnify`.

## Layers

| Layer | Package | Responsibility |
|---|---|---|
| Canonical models | `internal/payment/gateway` (`models.go`, `normalize.go`) | Provider-independent types, integer kobo amounts, normalized statuses with raw preservation |
| Interfaces | `internal/payment/gateway` (`interfaces.go`) | Capability-specific contracts |
| Errors | `internal/payment/gateway` (`errors.go`) | `ProviderError` with canonical kinds and ambiguity semantics |
| Registry | `internal/payment/gateway` (`registry.go`) | Registration, lookup, default selection, capability dispatch, ownership |
| Adapter | `internal/payment/paystack` (`adapter.go`) | Paystack implementation of the contracts |
| Consumers | `payout`, `payment`, `beneficiary`, `webhook` | Business logic that never imports provider HTTP details |

## Dependency direction

```
payout / payment / beneficiary / webhook
                 |
                 v
        gateway (interfaces, models, errors)
                 ^
          /------+------\
 paystack adapter   monnify adapter ---> provider HTTP clients
```

`gateway` imports no provider package. The adapter imports `gateway`; consumers import `gateway` only.

## Canonical models

- All financial amounts are `int64` kobo.
- `TransferResult` and `DepositRecord` carry both a normalized `Status` and the original `RawStatus`, so reconciliation and audits keep provider meaning.
- `DepositRecord` carries the documented authorization attribution fields (`Channel`, `ReceiverAccountNumber`, `ReceiverBank`, `SenderName`), which are essential for deciding whether money arrived through a PaySplit salary collection account.
- `NormalizedEvent` gives webhooks a provider-independent shape with `RawType` preserved.

## Registry

`gateway.NewRegistry(defaultName)` holds providers. `Register` rejects duplicates, `Get`/`Default`/`SetDefault` manage lookup, and typed accessors (`Transfers`, `Banks`, `VirtualAccounts`, `Transactions`, `Webhooks`, `Beneficiaries`, `VirtualAccountLookup`) validate both the provider's declared capabilities and its implementation, returning `ErrUnsupportedCapability` otherwise. `Ownership(name)` enforces that provider-specific references stay with their provider.

The application wires the registry in `internal/app/app.go` from `PAYMENT_PROVIDER` (default `paystack`). Paystack is registered at startup; an unknown provider name fails fast.

## What is NOT implemented yet

- No automatic **post-submission** failover (remediation F3, 2026-12-06): only proven pre-submission rejections may reroute automatically, and only through every eligibility gate. Post-submission terminal failures fail the payout without a second-provider submission.
- `internal/payment/gateway/gatewaytest` contains a **test-only fake provider**, not a real integration.

(True at original writing, since implemented: Phase 4 circuit breaker/retry in the resilient decorator, admin HTTP surface, and Phase 6 routing — see the addendum below.)

## Phase 6 routing layer (additive)

`internal/payment/routing/` sits between the payout service and the gateway registry: a pure, capability-aware eligibility/failover-policy engine plus persistence for routing decisions, funding snapshots/reservations, provider operational status and beneficiary mappings (migration `00007`). The gateway itself is unchanged except `ProviderError.PreSubmission` (local circuit-breaker refusals provably never reached the provider) and a `BreakerState` accessor on the resilient decorator. Paystack stays primary; Monnify stays secondary and real-failover-ineligible until sandbox-verified. See `docs/PAYMENT_ROUTING_ARCHITECTURE.md` and `docs/AUTOMATIC_FAILOVER_POLICY.md`.

## Adding a new provider

1. Create `internal/payment/<provider>` with its HTTP client.
2. Implement `gateway.Provider` plus the capability interfaces it really supports.
3. Map every provider error with `gateway.ProviderError`: 4xx → `ErrInvalidRequest`/`ErrAuthentication`, 429 → `ErrRateLimited`, 5xx/transport → ambiguous or unavailable. Never map an unknown outcome to `ErrTerminal`.
4. Preserve raw statuses and provider references on canonical results.
5. Declare only real capabilities in `Capabilities()`.
6. Register it in the app wiring and run the contract suite from `gatewaytest`.
