// Package payment provisions the Paystack collection infrastructure (customer
// and dedicated virtual account) used to receive salary payments.
package payment

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
)

// ErrProviderUnavailable is returned when Paystack is not configured.
var ErrProviderUnavailable = errors.New("payment provider is not configured")

// ErrIdentityRequired means the configured collection provider requires a
// BVN or NIN that was not supplied (or was supplied in an invalid format).
// The handler maps it to an actionable client error; no provider call has
// been made when this is returned.
var ErrIdentityRequired = errors.New("a BVN or NIN is required to create this collection account: submit identity_type (bvn or nin) and identity_number")

// ErrKYCRequired means the user has not completed KYC verification and the
// configured provider requires verified identity for collection accounts.
var ErrKYCRequired = errors.New("complete KYC verification before creating this collection account")

// ErrOwnershipRequired means the user has only demographic-matched identity
// evidence (tier 1) or none: ownership-dependent operations require
// liveness-backed face-match verification (tier >= 2).
var ErrOwnershipRequired = errors.New("ownership verification (face match with liveness) is required before this operation")

// ErrIdentityMismatch means the BVN/NIN supplied for provisioning is not
// the identity verifiably bound to this user (or binding is unavailable).
// Fail-closed: no provider request is made.
var ErrIdentityMismatch = errors.New("supplied identity does not match the verified KYC identity for this account")

// IdentityInput carries a user-supplied BVN/NIN provided transiently at
// account-setup time for providers that require identity (Monnify reserved
// accounts). It is forwarded to the provider in memory only: never persisted
// by PaySplit and never logged. PaySplit's KYC flow verifies identity with
// Bytid and stores only a masked identifier, so the raw number is NOT
// available from KYC records — the user supplies it explicitly here under
// their authenticated session.
type IdentityInput struct {
	Type   string // "bvn" | "nin"
	Number string
}

// identityRequiringProvisioner is implemented by adapters whose virtual
// account provisioning requires a BVN/NIN (Monnify).
type identityRequiringProvisioner interface {
	IdentityRequired() bool
}

// VirtualAccount is the dedicated account that receives salary payments.
type VirtualAccount struct {
	ID                       uuid.UUID `json:"id"`
	UserID                   uuid.UUID `json:"user_id"`
	Provider                 string    `json:"provider"`
	CustomerCode             *string   `json:"customer_code,omitempty"`
	ProviderAccountReference *string   `json:"provider_account_reference,omitempty"`
	AccountNumber            string    `json:"account_number"`
	AccountName              string    `json:"account_name"`
	BankName                 string    `json:"bank_name"`
	Status                   string    `json:"status"`
}

// IdentityBinder reports whether (identityType, number) is verifiably bound
// to userID (a verified KYC fingerprint match). Wired by app startup using
// the KYC service's keyed fingerprints.
type IdentityBinder func(ctx context.Context, userID uuid.UUID, identityType, number string) (bool, error)

// Service provisions collection accounts.
type Service struct {
	db             *database.DB
	accounts       gateway.VirtualAccountProvisioner
	preferredBank  string
	log            *slog.Logger
	identityBinder IdentityBinder
}

// WithIdentityBinder installs the KYC identity-binding check used before
// provisioning with identity-requiring providers (Monnify). Without a
// binder, identity-requiring provisioning fails closed.
func (s *Service) WithIdentityBinder(b IdentityBinder) *Service {
	s.identityBinder = b
	return s
}

// NewService wires collection-account provisioning against a provider-neutral
// gateway capability.
func NewService(db *database.DB, accounts gateway.VirtualAccountProvisioner, preferredBank string, log *slog.Logger) *Service {
	return &Service{db: db, accounts: accounts, preferredBank: preferredBank, log: log}
}

// Get returns the active virtual account for a user.
func (s *Service) Get(ctx context.Context, userID uuid.UUID) (*VirtualAccount, error) {
	return scanAccount(s.db.Pool.QueryRow(ctx, `SELECT id, user_id, provider, customer_code,
		provider_account_reference, account_number, account_name, bank_name, status
		FROM virtual_accounts WHERE user_id = $1 AND status = 'active' ORDER BY created_at LIMIT 1`, userID))
}

// Setup creates (or returns) the user's dedicated virtual account. It never
// invents an account number when the provider is unavailable.
//
// When the provisioner requires identity (Monnify), the user must have
// completed KYC verification (tier >= 1) and must supply the BVN/NIN via
// identity for this call; the number is forwarded transiently to the
// provider only and is never stored or logged here. The provider-issued
// account reference is persisted so inbound deposits can be attributed
// authoritatively to this account (migration 00006).
func (s *Service) Setup(ctx context.Context, u *user.User, identity IdentityInput) (*VirtualAccount, error) {
	existing, err := s.Get(ctx, u.ID)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, database.ErrNotFound) {
		return nil, err
	}
	if s.accounts == nil {
		return nil, ErrProviderUnavailable
	}
	// Ownership gate (applies to EVERY collection provider, not only
	// identity-requiring ones): provisioning an account that can receive
	// salary and source payouts requires liveness-backed ownership
	// evidence (tier >= 2). Demographic-only matching (tier 1) or no KYC
	// (tier 0) never suffices — a renamed profile + matched demographics
	// must not unlock financial privileges.
	if u.KYCTier < 1 {
		return nil, ErrKYCRequired
	}
	if u.KYCTier < 2 {
		return nil, ErrOwnershipRequired
	}
	identity = IdentityInput{Type: strings.ToLower(strings.TrimSpace(identity.Type)), Number: strings.TrimSpace(identity.Number)}
	if req, ok := s.accounts.(identityRequiringProvisioner); ok && req.IdentityRequired() {
		if identity.Number == "" {
			return nil, ErrIdentityRequired
		}
		if identity.Type != "bvn" && identity.Type != "nin" {
			return nil, ErrIdentityRequired
		}
		if !isElevenDigitIdentity(identity.Number) {
			return nil, ErrIdentityRequired
		}
		// Identity binding (never tier alone): the supplied number must be
		// the identity verifiably bound to this user by KYC. Checked BEFORE
		// any provider request.
		if s.identityBinder == nil {
			return nil, ErrIdentityMismatch
		}
		match, berr := s.identityBinder(ctx, u.ID, identity.Type, identity.Number)
		if berr != nil || !match {
			return nil, ErrIdentityMismatch
		}
	}
	account, err := s.accounts.ProvisionVirtualAccount(ctx, gateway.VirtualAccountRequest{
		Email: u.Email, FirstName: u.FirstName, LastName: u.LastName,
		Phone: deref(u.Phone), PreferredBank: s.preferredBank,
		IdentityType: identity.Type, IdentityNumber: identity.Number,
	})
	if err != nil {
		if req, ok := s.accounts.(identityRequiringProvisioner); ok && req.IdentityRequired() && identity.Number == "" {
			return nil, ErrIdentityRequired
		}
		return nil, fmt.Errorf("provision virtual account: %w", err)
	}
	if account.AccountNumber == "" {
		return nil, errors.New("provider returned an empty account number")
	}
	a := &VirtualAccount{
		UserID: u.ID, Provider: account.Provider, CustomerCode: &account.CustomerCode,
		AccountNumber: account.AccountNumber, AccountName: account.AccountName,
		BankName: account.BankName, Status: "active",
	}
	if account.ProviderAccountReference != "" {
		ref := account.ProviderAccountReference
		a.ProviderAccountReference = &ref
	}
	err = s.db.Pool.QueryRow(ctx, `INSERT INTO virtual_accounts
		(user_id, provider, customer_code, provider_account_reference, account_number, account_name, bank_name, status)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, 'active')
		RETURNING id`, a.UserID, a.Provider, a.CustomerCode,
		account.ProviderAccountReference, a.AccountNumber, a.AccountName, a.BankName).Scan(&a.ID)
	if err != nil {
		mapped := database.MapError(err)
		if errors.Is(mapped, database.ErrConflict) {
			// A concurrent setup created the (provider, reference) account
			// first (partial unique index, migration 00006): return the
			// existing account instead of creating a duplicate.
			if existing, gerr := s.Get(ctx, u.ID); gerr == nil {
				return existing, nil
			}
		}
		return nil, mapped
	}
	s.log.Info("provisioned dedicated virtual account", "user_id", u.ID, "provider", a.Provider, "bank", a.BankName)
	return a, nil
}

func isElevenDigitIdentity(s string) bool {
	if len(s) != 11 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func scanAccount(row pgxRow) (*VirtualAccount, error) {
	var a VirtualAccount
	err := row.Scan(&a.ID, &a.UserID, &a.Provider, &a.CustomerCode, &a.ProviderAccountReference,
		&a.AccountNumber, &a.AccountName, &a.BankName, &a.Status)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &a, nil
}

type pgxRow interface {
	Scan(dest ...any) error
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
