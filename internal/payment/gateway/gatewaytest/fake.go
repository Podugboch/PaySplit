// Package gatewaytest provides a test-only fake payment provider and a
// reusable contract suite. The fake is NOT a real secondary payment
// integration; it exists to prove that business logic depends only on the
// gateway interfaces.
package gatewaytest

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// FakeProvider is an in-memory gateway.Provider for automated tests.
type FakeProvider struct {
	mu                sync.Mutex
	caps              gateway.Capabilities
	InitiateErr       error
	VerifyErr         error
	ListErr           error
	InitiateCalls     int
	VerifyCalls       int
	VerifyFailures    int
	Transfers         map[string]*gateway.TransferResult
	Deposits          map[string]*gateway.DepositRecord
	WebhookSecret     string
	ProvisionedUser   string
	WebhookHeaderName string
}

// NewFakeProvider returns a fake supporting every capability.
func NewFakeProvider() *FakeProvider {
	f := &FakeProvider{
		caps:          gateway.Capabilities{},
		Transfers:     map[string]*gateway.TransferResult{},
		Deposits:      map[string]*gateway.DepositRecord{},
		WebhookSecret: "fake-webhook-secret", WebhookHeaderName: "X-Fake-Signature", // #nosec G101 -- synthetic test-fixture secret, not a real credential
	}
	for _, c := range []gateway.Capability{
		gateway.CapVirtualAccounts, gateway.CapVirtualAccountVerification, gateway.CapBankListing,
		gateway.CapAccountResolution, gateway.CapBeneficiaryRegistration, gateway.CapTransferInitiation,
		gateway.CapTransferVerification, gateway.CapTransactionListing, gateway.CapDepositDiscovery,
		gateway.CapWebhookVerification, gateway.CapWebhookNormalization, gateway.CapHealthMonitoring,
	} {
		f.caps[c] = true
	}
	return f
}

// WithoutCapability disables one capability for unsupported-operation tests.
func (f *FakeProvider) WithoutCapability(c gateway.Capability) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.caps, c)
}

// Name implements gateway.Provider.
func (f *FakeProvider) Name() string { return "fake" }

// Capabilities implements gateway.Provider.
func (f *FakeProvider) Capabilities() gateway.Capabilities {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := gateway.Capabilities{}
	for k, v := range f.caps {
		out[k] = v
	}
	return out
}

// ProvisionVirtualAccount implements gateway.VirtualAccountProvisioner.
func (f *FakeProvider) ProvisionVirtualAccount(_ context.Context, req gateway.VirtualAccountRequest) (*gateway.VirtualAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ProvisionedUser = req.Email
	return &gateway.VirtualAccount{Provider: f.Name(), CustomerCode: "CUS_fake", ProviderAccountReference: "fake-acct-ref",
		AccountNumber: "0000000001",
		AccountName:   "FAKE / " + req.FirstName, BankName: "Fake Bank", Currency: "NGN", Active: true}, nil
}

// GetVirtualAccount implements gateway.VirtualAccountVerifier.
func (f *FakeProvider) GetVirtualAccount(_ context.Context, customerCode string) (*gateway.VirtualAccount, error) {
	return &gateway.VirtualAccount{Provider: f.Name(), CustomerCode: customerCode, AccountNumber: "0000000001",
		AccountName: "FAKE", BankName: "Fake Bank", Currency: "NGN", Active: true}, nil
}

// ListBanks implements gateway.BankDirectory.
func (f *FakeProvider) ListBanks(context.Context) ([]gateway.Bank, error) {
	return []gateway.Bank{{Name: "Fake Bank", Code: "000", Slug: "fake-bank", Country: "Nigeria"}}, nil
}

// ResolveAccount implements gateway.BankDirectory.
func (f *FakeProvider) ResolveAccount(_ context.Context, accountNumber, bankCode string) (*gateway.ResolvedAccount, error) {
	if len(accountNumber) != 10 {
		return nil, &gateway.ProviderError{Provider: f.Name(), Operation: "resolve_account",
			Kind: gateway.ErrInvalidRequest, Message: "invalid account number"}
	}
	return &gateway.ResolvedAccount{AccountNumber: accountNumber, AccountName: "JANE DOE", BankCode: bankCode}, nil
}

// RegisterBeneficiary implements gateway.BeneficiaryRegistrar.
func (f *FakeProvider) RegisterBeneficiary(_ context.Context, req gateway.BeneficiaryRequest) (*gateway.BeneficiaryRegistration, error) {
	return &gateway.BeneficiaryRegistration{Provider: f.Name(), RecipientCode: "RCP_fake", Name: req.Name, Domain: "nuban"}, nil
}

// InitiateTransfer implements gateway.TransferService.
func (f *FakeProvider) InitiateTransfer(_ context.Context, req gateway.TransferRequest) (*gateway.TransferResult, error) {
	f.mu.Lock()
	f.InitiateCalls++
	initErr := f.InitiateErr
	f.mu.Unlock()
	if initErr != nil {
		return nil, initErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	res := &gateway.TransferResult{Provider: f.Name(), Reference: req.Reference,
		ProviderReference: req.Reference, TransferCode: "TRF_fake", Status: gateway.TransferSuccess,
		RawStatus: "success", AmountKobo: req.AmountKobo}
	f.Transfers[req.Reference] = res
	return res, nil
}

// VerifyTransfer implements gateway.TransferService.
func (f *FakeProvider) VerifyTransfer(_ context.Context, reference string) (*gateway.TransferResult, error) {
	f.mu.Lock()
	f.VerifyCalls++
	if f.VerifyFailures > 0 {
		f.VerifyFailures--
		f.mu.Unlock()
		return nil, &gateway.ProviderError{Provider: "fake", Operation: "verify_transfer", Kind: gateway.ErrUnavailable}
	}
	verifyErr := f.VerifyErr
	f.mu.Unlock()
	if verifyErr != nil {
		return nil, verifyErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	res, ok := f.Transfers[reference]
	if !ok {
		return nil, &gateway.ProviderError{Provider: f.Name(), Operation: "verify_transfer",
			Kind: gateway.ErrInvalidRequest, Message: "unknown reference"}
	}
	return res, nil
}

// ListTransactions implements gateway.TransactionService.
func (f *FakeProvider) ListTransactions(context.Context, gateway.TransactionQuery) ([]gateway.DepositRecord, error) {
	if f.ListErr != nil {
		return nil, f.ListErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]gateway.DepositRecord, 0, len(f.Deposits))
	for _, d := range f.Deposits {
		out = append(out, *d)
	}
	return out, nil
}

// VerifyTransaction implements gateway.TransactionService.
func (f *FakeProvider) VerifyTransaction(_ context.Context, reference string) (*gateway.DepositRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.Deposits[reference]
	if !ok {
		return nil, &gateway.ProviderError{Provider: f.Name(), Operation: "verify_transaction",
			Kind: gateway.ErrInvalidRequest, Message: "unknown reference"}
	}
	return d, nil
}

// AddDeposit seeds a collection transaction.
func (f *FakeProvider) AddDeposit(d gateway.DepositRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d.Provider = f.Name()
	f.Deposits[d.Reference] = &d
}

// VerifyWebhook implements gateway.WebhookVerifier.
func (f *FakeProvider) VerifyWebhook(body []byte, headers http.Header) bool {
	return headers.Get(f.WebhookHeaderName) == f.WebhookSecret
}

// NormalizeWebhook implements gateway.WebhookNormalizer.
func (f *FakeProvider) NormalizeWebhook(body []byte) (*gateway.NormalizedEvent, error) {
	if len(body) == 0 {
		return nil, &gateway.ProviderError{Provider: f.Name(), Operation: "normalize_webhook",
			Kind: gateway.ErrInvalidRequest, Message: "empty body"}
	}
	return &gateway.NormalizedEvent{Provider: f.Name(), EventID: string(body), EventType: "deposit.success",
		RawType: "charge.success", Reference: string(body), Status: "success"}, nil
}

// CheckHealth implements gateway.HealthChecker.
func (f *FakeProvider) CheckHealth(context.Context) error { return nil }

var (
	_ gateway.Provider                  = (*FakeProvider)(nil)
	_ gateway.VirtualAccountProvisioner = (*FakeProvider)(nil)
	_ gateway.VirtualAccountVerifier    = (*FakeProvider)(nil)
	_ gateway.BankDirectory             = (*FakeProvider)(nil)
	_ gateway.BeneficiaryRegistrar      = (*FakeProvider)(nil)
	_ gateway.TransferService           = (*FakeProvider)(nil)
	_ gateway.TransactionService        = (*FakeProvider)(nil)
	_ gateway.WebhookVerifier           = (*FakeProvider)(nil)
	_ gateway.WebhookNormalizer         = (*FakeProvider)(nil)
	_ gateway.HealthChecker             = (*FakeProvider)(nil)
)

// Contract exercises a gateway.Provider through the registry. It verifies
// registration, lookup, capability discovery, typed dispatch, unsupported
// capability errors, transaction ownership isolation and normalized models.
// It is provider-agnostic and is run against the fake and against real
// adapters.
type contractConfig struct {
	webhookHeaders func(body []byte) http.Header
}

// ContractOption customizes the contract run.
type ContractOption func(*contractConfig)

// WithWebhookHeaders supplies valid signature headers for a provider.
func WithWebhookHeaders(fn func(body []byte) http.Header) ContractOption {
	return func(c *contractConfig) { c.webhookHeaders = fn }
}

// Contract exercises a gateway.Provider through the registry.
func Contract(t interface {
	Helper()
	Fatalf(string, ...any)
}, p gateway.Provider, opts ...ContractOption) {
	t.Helper()
	var cc contractConfig
	for _, o := range opts {
		o(&cc)
	}
	ctx := context.Background()
	reg := gateway.NewRegistry(p.Name())
	if err := reg.Register(p); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := reg.Register(p); err == nil {
		t.Fatalf("duplicate registration must fail")
	}
	got, err := reg.Get(p.Name())
	if err != nil || got.Name() != p.Name() {
		t.Fatalf("lookup: %v %v", got, err)
	}
	if _, err := reg.Get("does-not-exist"); !errors.Is(err, gateway.ErrProviderNotFound) {
		t.Fatalf("unknown provider error = %v", err)
	}
	if err := reg.SetDefault(p.Name()); err != nil {
		t.Fatalf("set default: %v", err)
	}
	if d, err := reg.Default(); err != nil || d.Name() != p.Name() {
		t.Fatalf("default: %v %v", d, err)
	}
	caps, err := reg.CapabilitiesOf(p.Name())
	if err != nil || len(caps.List()) == 0 {
		t.Fatalf("capabilities: %v %v", caps, err)
	}

	if caps.Has(gateway.CapTransferInitiation) {
		tr, err := reg.Transfers(p.Name())
		if err != nil {
			t.Fatalf("transfers: %v", err)
		}
		res, err := tr.InitiateTransfer(ctx, gateway.TransferRequest{RecipientCode: "RCP_1", AmountKobo: 12345, Reference: "contract-ref"})
		if err != nil || res == nil || res.AmountKobo != 12345 || res.RawStatus == "" {
			t.Fatalf("initiate: %+v %v", res, err)
		}
		ver, err := tr.VerifyTransfer(ctx, "contract-ref")
		if err != nil || ver.Reference != "contract-ref" {
			t.Fatalf("verify: %+v %v", ver, err)
		}
		if res.Status != gateway.NormalizeTransferStatus(res.RawStatus) {
			t.Fatalf("status not normalized: %s vs %s", res.Status, res.RawStatus)
		}
	}

	if caps.Has(gateway.CapDepositDiscovery) {
		ts, err := reg.Transactions(p.Name())
		if err != nil {
			t.Fatalf("transactions: %v", err)
		}
		if fp, ok := p.(*FakeProvider); ok {
			fp.AddDeposit(gateway.DepositRecord{Reference: "dep-1", AmountKobo: 500, Currency: "NGN",
				Status: gateway.DepositSuccess, RawStatus: "success", Channel: "dedicated_nuban",
				ReceiverAccountNumber: "0000000001"})
		}
		list, err := ts.ListTransactions(ctx, gateway.TransactionQuery{Page: 1, PerPage: 10})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		_ = list
		if len(list) > 0 {
			if _, err := ts.VerifyTransaction(ctx, list[0].Reference); err != nil {
				t.Fatalf("verify transaction: %v", err)
			}
		}
	}

	if caps.Has(gateway.CapWebhookVerification) {
		wh, err := reg.Webhooks(p.Name())
		if err != nil {
			t.Fatalf("webhooks: %v", err)
		}
		h := http.Header{}
		if cc.webhookHeaders != nil {
			h = cc.webhookHeaders([]byte(`{"ok":true}`))
		} else if fp, ok := p.(*FakeProvider); ok {
			h.Set(fp.WebhookHeaderName, fp.WebhookSecret)
		}
		if !wh.VerifyWebhook([]byte(`{"ok":true}`), h) {
			t.Fatalf("valid webhook rejected")
		}
		if wh.VerifyWebhook([]byte(`{"ok":true}`), http.Header{}) {
			t.Fatalf("unsigned webhook accepted")
		}
	}

	// Unsupported capabilities must produce an explicit error.
	fp, isFake := p.(*FakeProvider)
	if isFake {
		fp.WithoutCapability(gateway.CapTransferInitiation)
		if _, err := reg.Transfers(p.Name()); !errors.Is(err, gateway.ErrUnsupportedCapability) {
			t.Fatalf("unsupported capability error = %v", err)
		}
	}

	// Provider-specific ownership: references are resolved per provider.
	if _, err := reg.Ownership("other-provider"); !errors.Is(err, gateway.ErrProviderNotFound) {
		t.Fatalf("ownership isolation = %v", err)
	}
	if own, err := reg.Ownership(p.Name()); err != nil || own.Name() != p.Name() {
		t.Fatalf("ownership: %v %v", own, err)
	}
}

// Ensure clock helpers stay deterministic in tests.
var _ = time.Now
