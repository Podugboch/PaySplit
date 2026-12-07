package gateway

import (
	"context"
	"net/http"
)

// Provider is the base contract every payment provider implements.
type Provider interface {
	// Name returns the stable provider identifier stored on financial rows.
	Name() string
	// Capabilities declares which optional interfaces are implemented.
	Capabilities() Capabilities
}

// VirtualAccountProvisioner creates collection accounts.
type VirtualAccountProvisioner interface {
	ProvisionVirtualAccount(ctx context.Context, req VirtualAccountRequest) (*VirtualAccount, error)
}

// VirtualAccountVerifier looks up a collection account at the provider.
type VirtualAccountVerifier interface {
	GetVirtualAccount(ctx context.Context, customerCode string) (*VirtualAccount, error)
}

// BankDirectory lists banks and resolves account numbers.
type BankDirectory interface {
	ListBanks(ctx context.Context) ([]Bank, error)
	ResolveAccount(ctx context.Context, accountNumber, bankCode string) (*ResolvedAccount, error)
}

// BeneficiaryRegistrar registers transfer destinations.
type BeneficiaryRegistrar interface {
	RegisterBeneficiary(ctx context.Context, req BeneficiaryRequest) (*BeneficiaryRegistration, error)
}

// TransferService initiates and verifies outbound transfers.
type TransferService interface {
	InitiateTransfer(ctx context.Context, req TransferRequest) (*TransferResult, error)
	VerifyTransfer(ctx context.Context, reference string) (*TransferResult, error)
}

// TransactionService lists and verifies inbound transactions.
type TransactionService interface {
	ListTransactions(ctx context.Context, q TransactionQuery) ([]DepositRecord, error)
	VerifyTransaction(ctx context.Context, reference string) (*DepositRecord, error)
}

// WebhookVerifier checks a provider signature over the raw body.
type WebhookVerifier interface {
	VerifyWebhook(body []byte, headers http.Header) bool
}

// WebhookNormalizer converts a provider payload into a canonical event.
type WebhookNormalizer interface {
	NormalizeWebhook(body []byte) (*NormalizedEvent, error)
}

// HealthChecker reports provider availability.
type HealthChecker interface {
	CheckHealth(ctx context.Context) error
}
