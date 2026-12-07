# Provider Adapter Contract

Every payment provider adapter must satisfy the contracts in `internal/payment/gateway`. The reusable suite lives in `internal/payment/gateway/gatewaytest` (`Contract(t, provider, opts...)`) and is run against both the test-only fake provider and the real Paystack adapter.

## Base contract

```go
type Provider interface {
	Name() string                 // stable identifier persisted on financial rows
	Capabilities() Capabilities   // only operations the adapter really supports
}
```

Rules:
- `Name()` is lowercase, stable, and matches the `provider` column stored on deposits, payouts, attempts and webhook events.
- `Capabilities()` must not advertise an operation the adapter cannot perform.

## Capability interfaces

```go
type VirtualAccountProvisioner interface {
	ProvisionVirtualAccount(ctx context.Context, req VirtualAccountRequest) (*VirtualAccount, error)
}

type VirtualAccountVerifier interface {
	GetVirtualAccount(ctx context.Context, customerCode string) (*VirtualAccount, error)
}

type BankDirectory interface {
	ListBanks(ctx context.Context) ([]Bank, error)
	ResolveAccount(ctx context.Context, accountNumber, bankCode string) (*ResolvedAccount, error)
}

type BeneficiaryRegistrar interface {
	RegisterBeneficiary(ctx context.Context, req BeneficiaryRequest) (*BeneficiaryRegistration, error)
}

type TransferService interface {
	InitiateTransfer(ctx context.Context, req TransferRequest) (*TransferResult, error)
	VerifyTransfer(ctx context.Context, reference string) (*TransferResult, error)
}

type TransactionService interface {
	ListTransactions(ctx context.Context, q TransactionQuery) ([]DepositRecord, error)
	VerifyTransaction(ctx context.Context, reference string) (*DepositRecord, error)
}

type WebhookVerifier interface {
	VerifyWebhook(body []byte, headers http.Header) bool
}

type WebhookNormalizer interface {
	NormalizeWebhook(body []byte) (*NormalizedEvent, error)
}

type HealthChecker interface {
	CheckHealth(ctx context.Context) error
}
```

## Behavioral requirements

1. **Kobo only.** Amounts are integer kobo; no floats.
2. **Raw meaning preserved.** `TransferResult.RawStatus` and `DepositRecord.RawStatus` always hold the provider's original status.
3. **Attribution.** `DepositRecord` must populate `Channel` and `ReceiverAccountNumber` when the provider documents them. Deposit crediting requires dedicated-account attribution; a customer identifier alone is insufficient.
4. **Ambiguity.** Transport failures, timeouts, 429 and 5xx map to `ErrAmbiguous`, `ErrTimeout`, `ErrRateLimited` or `ErrUnavailable`. Only an explicit provider rejection may map to `ErrTerminal`.
5. **Idempotency.** Transfer references are stable per attempt; the adapter must send the same reference on retries of the same attempt.
6. **No fabrication.** A missing or disabled integration returns `ErrUnavailable`, never a synthetic success.
7. **Webhook verification first.** Signature verification happens on the raw body before any parsing or persistence.

## Error model

```go
type ProviderError struct {
	Provider   string
	Operation  string
	Kind       ErrorKind // invalid_request|authentication|unsupported|insufficient_funding|
	                     // rate_limited|provider_unavailable|network_timeout|terminal_failure|ambiguous_outcome
	StatusCode int
	RawStatus  string
	Message    string
	Err        error
}
```

`Ambiguous()` is true for `ambiguous_outcome`, `network_timeout`, `provider_unavailable` and `rate_limited`. `gateway.IsAmbiguous(err)` also treats unclassified errors as ambiguous, so funds are never released on an unknown outcome.

## Paystack adapter evidence

- `internal/payment/paystack/adapter.go` implements all interfaces.
- `internal/payment/paystack/adapter_test.go` runs the shared contract and checks error classification (401, 422, 429, 500, 503), transport ambiguity and disabled-integration behavior.
