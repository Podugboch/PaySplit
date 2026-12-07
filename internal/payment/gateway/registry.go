package gateway

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// ErrProviderNotFound is returned for an unknown provider identifier.
var ErrProviderNotFound = errors.New("gateway: provider not registered")

// ErrUnsupportedCapability is returned when a provider does not implement an
// operation. Callers must handle it explicitly instead of silently degrading.
var ErrUnsupportedCapability = errors.New("gateway: provider does not support this capability")

// Registry holds the configured providers and the default selection.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
	def       string
}

// NewRegistry builds an empty registry with a default provider name.
func NewRegistry(defaultProvider string) *Registry {
	return &Registry{providers: make(map[string]Provider), def: defaultProvider}
}

// Register adds a provider. Names must be unique and non-empty.
func (r *Registry) Register(p Provider) error {
	if p == nil || p.Name() == "" {
		return errors.New("gateway: provider must have a name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.providers[p.Name()]; exists {
		return fmt.Errorf("gateway: provider %q already registered", p.Name())
	}
	r.providers[p.Name()] = p
	return nil
}

// Get looks a provider up by identifier.
func (r *Registry) Get(name string) (Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, name)
	}
	return p, nil
}

// Default returns the configured default provider.
func (r *Registry) Default() (Provider, error) { return r.Get(r.defaultName()) }

func (r *Registry) defaultName() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.def
}

// SetDefault changes the default provider after validating it exists.
func (r *Registry) SetDefault(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.providers[name]; !ok {
		return fmt.Errorf("%w: %s", ErrProviderNotFound, name)
	}
	r.def = name
	return nil
}

// Names lists registered providers.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.providers))
	for n := range r.providers {
		out = append(out, n)
	}
	return out
}

// CapabilitiesOf reports a provider's declared capabilities.
func (r *Registry) CapabilitiesOf(name string) (Capabilities, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	return p.Capabilities(), nil
}

func require[T any](p Provider, cap Capability) (T, error) {
	var zero T
	if !p.Capabilities().Has(cap) {
		return zero, fmt.Errorf("%w: provider %s, capability %s", ErrUnsupportedCapability, p.Name(), cap)
	}
	v, ok := any(p).(T)
	if !ok {
		return zero, fmt.Errorf("%w: provider %s does not implement %s", ErrUnsupportedCapability, p.Name(), cap)
	}
	return v, nil
}

// VirtualAccounts returns the provisioning capability for a provider.
func (r *Registry) VirtualAccounts(name string) (VirtualAccountProvisioner, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	return require[VirtualAccountProvisioner](p, CapVirtualAccounts)
}

// VirtualAccountLookup returns the verification capability for a provider.
func (r *Registry) VirtualAccountLookup(name string) (VirtualAccountVerifier, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	return require[VirtualAccountVerifier](p, CapVirtualAccountVerification)
}

// Banks returns the bank directory capability for a provider. A provider may
// support account resolution without supporting bank listing.
func (r *Registry) Banks(name string) (BankDirectory, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	if !p.Capabilities().Has(CapBankListing) && !p.Capabilities().Has(CapAccountResolution) {
		return nil, fmt.Errorf("%w: provider %s, capabilities %s/%s", ErrUnsupportedCapability,
			p.Name(), CapBankListing, CapAccountResolution)
	}
	v, ok := any(p).(BankDirectory)
	if !ok {
		return nil, fmt.Errorf("%w: provider %s does not implement bank directory", ErrUnsupportedCapability, p.Name())
	}
	return v, nil
}

// Beneficiaries returns the beneficiary capability for a provider.
func (r *Registry) Beneficiaries(name string) (BeneficiaryRegistrar, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	return require[BeneficiaryRegistrar](p, CapBeneficiaryRegistration)
}

// Transfers returns the transfer capability for a provider.
func (r *Registry) Transfers(name string) (TransferService, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	return require[TransferService](p, CapTransferInitiation)
}

// Transactions returns the transaction capability for a provider.
func (r *Registry) Transactions(name string) (TransactionService, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	return require[TransactionService](p, CapTransactionListing)
}

// Webhooks returns the webhook verification capability for a provider.
func (r *Registry) Webhooks(name string) (WebhookVerifier, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	return require[WebhookVerifier](p, CapWebhookVerification)
}

// Ownership returns the provider that owns a stored provider reference.
// Provider-specific references are never assumed to be portable.
func (r *Registry) Ownership(provider string) (Provider, error) { return r.Get(provider) }

var _ = context.Background
