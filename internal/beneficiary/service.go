package beneficiary

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/google/uuid"
)

// Provider is the subset of Paystack used by beneficiary management.
type Provider interface {
	ListBanks(ctx context.Context) ([]paystack.Bank, error)
	ResolveAccount(ctx context.Context, accountNumber, bankCode string) (*paystack.ResolvedAccount, error)
	CreateTransferRecipient(ctx context.Context, name, accountNumber, bankCode string) (*paystack.TransferRecipient, error)
}

var nubanPattern = regexp.MustCompile(`^\d{10}$`)

// Service implements beneficiary use cases.
type Service struct {
	db       *database.DB
	repo     *Repository
	provider Provider

	bankMu     sync.Mutex
	bankCache  []paystack.Bank
	bankExpiry time.Time
}

// NewService wires the beneficiary service. provider may be a disabled
// Paystack client; operations that need the bank network then fail explicitly.
func NewService(db *database.DB, repo *Repository, provider Provider) *Service {
	return &Service{db: db, repo: repo, provider: provider}
}

// Bank is a directory entry.
type Bank struct {
	Name string `json:"name"`
	Code string `json:"code"`
	Slug string `json:"slug"`
}

// Banks returns the Nigerian bank directory, cached for an hour.
func (s *Service) Banks(ctx context.Context) ([]Bank, error) {
	s.bankMu.Lock()
	if time.Now().Before(s.bankExpiry) && len(s.bankCache) > 0 {
		cached := s.bankCache
		s.bankMu.Unlock()
		return toBanks(cached), nil
	}
	s.bankMu.Unlock()

	banks, err := s.provider.ListBanks(ctx)
	if err != nil {
		return nil, mapProviderErr(err)
	}
	s.bankMu.Lock()
	s.bankCache, s.bankExpiry = banks, time.Now().Add(time.Hour)
	s.bankMu.Unlock()
	return toBanks(banks), nil
}

func toBanks(in []paystack.Bank) []Bank {
	out := make([]Bank, 0, len(in))
	for _, b := range in {
		out = append(out, Bank{Name: b.Name, Code: b.Code, Slug: b.Slug})
	}
	return out
}

// ResolvedAccount is a validated account.
type ResolvedAccount struct {
	AccountNumber string `json:"account_number"`
	AccountName   string `json:"account_name"`
	BankCode      string `json:"bank_code"`
}

// Resolve validates an account number with the bank.
func (s *Service) Resolve(ctx context.Context, accountNumber, bankCode string) (*ResolvedAccount, error) {
	accountNumber, bankCode = strings.TrimSpace(accountNumber), strings.TrimSpace(bankCode)
	if !nubanPattern.MatchString(accountNumber) || bankCode == "" {
		return nil, ErrInvalidAccount
	}
	resolved, err := s.provider.ResolveAccount(ctx, accountNumber, bankCode)
	if err != nil {
		return nil, mapProviderErr(err)
	}
	if resolved.AccountName == "" {
		return nil, ErrInvalidAccount
	}
	return &ResolvedAccount{AccountNumber: resolved.AccountNumber, AccountName: resolved.AccountName, BankCode: bankCode}, nil
}

// CreateInput describes a new beneficiary.
type CreateInput struct {
	Name          string
	BankCode      string
	BankName      string
	AccountNumber string
}

// Create resolves the account, registers a Paystack recipient and stores the
// beneficiary.
func (s *Service) Create(ctx context.Context, userID uuid.UUID, in CreateInput) (*Beneficiary, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.BankCode = strings.TrimSpace(in.BankCode)
	in.BankName = strings.TrimSpace(in.BankName)
	in.AccountNumber = strings.TrimSpace(in.AccountNumber)
	if in.Name == "" || len(in.Name) > 120 || !nubanPattern.MatchString(in.AccountNumber) || in.BankCode == "" {
		return nil, ErrInvalidAccount
	}
	resolved, err := s.Resolve(ctx, in.AccountNumber, in.BankCode)
	if err != nil {
		return nil, err
	}
	recipient, err := s.provider.CreateTransferRecipient(ctx, resolved.AccountName, in.AccountNumber, in.BankCode)
	if err != nil {
		return nil, mapProviderErr(err)
	}
	b := &Beneficiary{
		UserID: userID, Name: in.Name, BankCode: in.BankCode, BankName: in.BankName,
		AccountNumber: in.AccountNumber, AccountName: resolved.AccountName,
		RecipientCode: &recipient.RecipientCode, Status: "active",
	}
	if err := s.repo.Create(ctx, s.db.Pool, b); err != nil {
		if errors.Is(err, database.ErrConflict) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	return b, nil
}

// UpdateInput contains optional changes.
type UpdateInput struct {
	Name          *string
	BankCode      *string
	BankName      *string
	AccountNumber *string
}

// Update applies changes, re-validating and re-registering the recipient when
// the account changes.
func (s *Service) Update(ctx context.Context, userID, id uuid.UUID, in UpdateInput) (*Beneficiary, error) {
	b, err := s.repo.GetForUser(ctx, s.db.Pool, id, userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 120 {
			return nil, ErrInvalidAccount
		}
		b.Name = name
	}
	accountChanged := false
	if in.BankCode != nil && strings.TrimSpace(*in.BankCode) != b.BankCode {
		b.BankCode, accountChanged = strings.TrimSpace(*in.BankCode), true
	}
	if in.BankName != nil {
		b.BankName = strings.TrimSpace(*in.BankName)
	}
	if in.AccountNumber != nil && strings.TrimSpace(*in.AccountNumber) != b.AccountNumber {
		b.AccountNumber, accountChanged = strings.TrimSpace(*in.AccountNumber), true
	}
	if accountChanged {
		resolved, err := s.Resolve(ctx, b.AccountNumber, b.BankCode)
		if err != nil {
			return nil, err
		}
		recipient, err := s.provider.CreateTransferRecipient(ctx, resolved.AccountName, b.AccountNumber, b.BankCode)
		if err != nil {
			return nil, mapProviderErr(err)
		}
		b.AccountName = resolved.AccountName
		b.RecipientCode = &recipient.RecipientCode
	}
	updated, err := s.repo.Update(ctx, s.db.Pool, b)
	if err != nil {
		if errors.Is(err, database.ErrConflict) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	return updated, nil
}

// Delete archives a beneficiary.
func (s *Service) Delete(ctx context.Context, userID, id uuid.UUID) error {
	err := s.repo.SoftDelete(ctx, s.db.Pool, id, userID)
	if errors.Is(err, database.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// List returns a user's beneficiaries.
func (s *Service) List(ctx context.Context, userID uuid.UUID, limit, offset int) ([]Beneficiary, error) {
	return s.repo.List(ctx, s.db.Pool, userID, limit, offset)
}

// Get returns one beneficiary.
func (s *Service) Get(ctx context.Context, userID, id uuid.UUID) (*Beneficiary, error) {
	b, err := s.repo.GetForUser(ctx, s.db.Pool, id, userID)
	if errors.Is(err, database.ErrNotFound) {
		return nil, ErrNotFound
	}
	return b, err
}

func mapProviderErr(err error) error {
	if errors.Is(err, paystack.ErrDisabled) {
		return ErrProviderUnavailable
	}
	var apiErr *paystack.APIError
	if errors.As(err, &apiErr) {
		return ErrInvalidAccount
	}
	return err
}
