// Package gateway defines provider-neutral payment interfaces and canonical
// models. Business services depend on these interfaces; provider adapters
// (for example the Paystack adapter) translate between provider payloads and
// these types. Amounts are always integer kobo.
package gateway

import (
	"time"
)

// Capability identifies one provider function.
type Capability string

// Capabilities a provider may support.
const (
	CapVirtualAccounts            Capability = "virtual_accounts"
	CapVirtualAccountVerification Capability = "virtual_account_verification"
	CapBankListing                Capability = "bank_listing"
	CapAccountResolution          Capability = "account_resolution"
	CapBeneficiaryRegistration    Capability = "beneficiary_registration"
	CapTransferInitiation         Capability = "transfer_initiation"
	CapTransferVerification       Capability = "transfer_verification"
	CapTransactionListing         Capability = "transaction_listing"
	CapDepositDiscovery           Capability = "deposit_discovery"
	CapWebhookVerification        Capability = "webhook_verification" // #nosec G101 -- capability identifier string, not a credential
	CapWebhookNormalization       Capability = "webhook_normalization"
	CapHealthMonitoring           Capability = "health_monitoring"
)

// Capabilities is a provider's declared support set.
type Capabilities map[Capability]bool

// Has reports whether the capability is declared.
func (c Capabilities) Has(cap Capability) bool { return c != nil && c[cap] }

// List returns the declared capabilities in a stable order.
func (c Capabilities) List() []Capability {
	order := []Capability{
		CapVirtualAccounts, CapVirtualAccountVerification, CapBankListing, CapAccountResolution,
		CapBeneficiaryRegistration, CapTransferInitiation, CapTransferVerification,
		CapTransactionListing, CapDepositDiscovery, CapWebhookVerification,
		CapWebhookNormalization, CapHealthMonitoring,
	}
	out := make([]Capability, 0, len(c))
	for _, cap := range order {
		if c.Has(cap) {
			out = append(out, cap)
		}
	}
	return out
}

// Bank is a bank directory entry.
type Bank struct {
	Name    string `json:"name"`
	Code    string `json:"code"`
	Slug    string `json:"slug"`
	Country string `json:"country"`
}

// ResolvedAccount is the result of account-number resolution.
type ResolvedAccount struct {
	AccountNumber string `json:"account_number"`
	AccountName   string `json:"account_name"`
	BankCode      string `json:"bank_code,omitempty"`
}

// VirtualAccountRequest asks a provider to provision a collection account.
// IdentityNumber is a BVN or NIN required by some providers; it is transient
// request data that PaySplit must never persist or log.
type VirtualAccountRequest struct {
	Email          string
	FirstName      string
	LastName       string
	Phone          string
	PreferredBank  string
	IdentityType   string // "bvn" or "nin"
	IdentityNumber string
}

// VirtualAccount is a canonical collection account.
type VirtualAccount struct {
	Provider      string `json:"provider"`
	CustomerCode  string `json:"customer_code"`
	AccountNumber string `json:"account_number"`
	AccountName   string `json:"account_name"`
	BankName      string `json:"bank_name"`
	Currency      string `json:"currency"`
	Active        bool   `json:"active"`
	// ProviderAccountReference is the provider-issued collection account
	// reference used for authoritative deposit attribution (e.g. Monnify
	// accountReference). Empty for providers whose attribution key is the
	// account number itself (Paystack). Persisted on virtual_accounts.
	ProviderAccountReference string `json:"provider_account_reference,omitempty"`
}

// BeneficiaryRequest registers a transfer destination.
type BeneficiaryRequest struct {
	Name          string
	AccountNumber string
	BankCode      string
}

// BeneficiaryRegistration is the provider handle for a destination.
type BeneficiaryRegistration struct {
	Provider      string `json:"provider"`
	RecipientCode string `json:"recipient_code"`
	Name          string `json:"name"`
	Domain        string `json:"domain,omitempty"`
}

// TransferDestination describes a bank account destination for providers
// that transfer directly to an account instead of a stored recipient token.
type TransferDestination struct {
	AccountNumber string
	BankCode      string
	AccountName   string
}

// TransferRequest initiates an outbound transfer. Providers use either the
// stored RecipientCode or the explicit Destination.
type TransferRequest struct {
	RecipientCode string
	AmountKobo    int64
	Reason        string
	Reference     string
	Destination   *TransferDestination
}

// TransferStatus is a normalized transfer state. RawStatus always preserves
// the provider's original value.
type TransferStatus string

// Normalized transfer statuses.
const (
	TransferPending    TransferStatus = "pending"
	TransferProcessing TransferStatus = "processing"
	TransferSuccess    TransferStatus = "success"
	TransferFailed     TransferStatus = "failed"
	TransferReversed   TransferStatus = "reversed"
	TransferUnknown    TransferStatus = "unknown"
)

// TransferResult is a canonical provider transfer answer.
type TransferResult struct {
	Provider          string         `json:"provider"`
	Reference         string         `json:"reference"`
	ProviderReference string         `json:"provider_reference,omitempty"`
	TransferCode      string         `json:"transfer_code,omitempty"`
	Status            TransferStatus `json:"status"`
	RawStatus         string         `json:"raw_status"`
	AmountKobo        int64          `json:"amount_kobo"`
	Reason            string         `json:"reason,omitempty"`
	FailureReason     string         `json:"failure_reason,omitempty"`
}

// DepositStatus is a normalized inbound transaction state.
type DepositStatus string

// Normalized deposit statuses.
const (
	DepositSuccess  DepositStatus = "success"
	DepositFailed   DepositStatus = "failed"
	DepositPending  DepositStatus = "pending"
	DepositReversed DepositStatus = "reversed"
	DepositUnknown  DepositStatus = "unknown"
)

// DepositRecord is a canonical inbound collection transaction. Attribution
// fields come from the provider's documented authorization object.
type DepositRecord struct {
	Provider      string        `json:"provider"`
	Reference     string        `json:"reference"`
	AmountKobo    int64         `json:"amount_kobo"`
	Currency      string        `json:"currency"`
	Status        DepositStatus `json:"status"`
	RawStatus     string        `json:"raw_status"`
	PaidAt        *time.Time    `json:"paid_at,omitempty"`
	CustomerEmail string        `json:"customer_email,omitempty"`
	CustomerCode  string        `json:"customer_code,omitempty"`
	Channel       string        `json:"channel,omitempty"`
	// AccountReference identifies the collection account that received the
	// payment, when the provider documents it.
	AccountReference      string `json:"account_reference,omitempty"`
	ReceiverAccountNumber string `json:"receiver_account_number,omitempty"`
	ReceiverBank          string `json:"receiver_bank,omitempty"`
	SenderName            string `json:"sender_name,omitempty"`
	// Sender evidence (Phase 10C.2): provider-reported sender bank,
	// account number, and narration from the VERIFIED transaction
	// record. Sensitive: SenderBankAccountNumber must be fingerprinted
	// before persistence and never logged or exposed via APIs.
	SenderBank              string `json:"sender_bank,omitempty"`
	SenderBankAccountNumber string `json:"sender_bank_account_number,omitempty"`
	Narration               string `json:"narration,omitempty"`
}

// TransactionQuery filters a transaction listing. AccountReference scopes
// providers that only list transactions per collection account.
type TransactionQuery struct {
	From             time.Time
	To               time.Time
	Status           string
	Page             int
	PerPage          int
	AccountReference string
}

// NormalizedEvent is a provider-independent webhook event.
type NormalizedEvent struct {
	Provider  string `json:"provider"`
	EventID   string `json:"event_id"`
	EventType string `json:"event_type"`
	RawType   string `json:"raw_type"`
	Reference string `json:"reference"`
	// AccountReference identifies the collection account that received a
	// deposit, when the provider documents it.
	AccountReference string `json:"account_reference,omitempty"`
	AmountKobo       int64  `json:"amount_kobo"`
	Status           string `json:"status,omitempty"`
	Reason           string `json:"reason,omitempty"`
	Email            string `json:"customer_email,omitempty"`
	// Sender evidence carried by the webhook payload, when the provider
	// sends it (Phase 10C.2). Enrichment via the verified transaction
	// record remains authoritative for classification.
	SenderName string     `json:"sender_name,omitempty"`
	Narration  string     `json:"narration,omitempty"`
	PaidAt     *time.Time `json:"paid_at,omitempty"`
}
