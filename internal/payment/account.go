// Package payment provisions the Paystack collection infrastructure (customer
// and dedicated virtual account) used to receive salary payments.
package payment

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
)

// ErrProviderUnavailable is returned when Paystack is not configured.
var ErrProviderUnavailable = errors.New("payment provider is not configured")

// VirtualAccount is the dedicated account that receives salary payments.
type VirtualAccount struct {
	ID            uuid.UUID `json:"id"`
	UserID        uuid.UUID `json:"user_id"`
	Provider      string    `json:"provider"`
	CustomerCode  *string   `json:"customer_code,omitempty"`
	AccountNumber string    `json:"account_number"`
	AccountName   string    `json:"account_name"`
	BankName      string    `json:"bank_name"`
	Status        string    `json:"status"`
}

// Service provisions collection accounts.
type Service struct {
	db            *database.DB
	client        *paystack.Client
	preferredBank string
	log           *slog.Logger
}

// NewService wires collection-account provisioning.
func NewService(db *database.DB, client *paystack.Client, preferredBank string, log *slog.Logger) *Service {
	return &Service{db: db, client: client, preferredBank: preferredBank, log: log}
}

// Get returns the active virtual account for a user.
func (s *Service) Get(ctx context.Context, userID uuid.UUID) (*VirtualAccount, error) {
	return scanAccount(s.db.Pool.QueryRow(ctx, `SELECT id, user_id, provider, customer_code,
		account_number, account_name, bank_name, status
		FROM virtual_accounts WHERE user_id = $1 AND status = 'active'`, userID))
}

// Setup creates (or returns) the user's dedicated virtual account. It never
// invents an account number when the provider is unavailable.
func (s *Service) Setup(ctx context.Context, u *user.User) (*VirtualAccount, error) {
	existing, err := s.Get(ctx, u.ID)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, database.ErrNotFound) {
		return nil, err
	}
	if s.client == nil || !s.client.Enabled() {
		return nil, ErrProviderUnavailable
	}
	customer, err := s.client.CreateCustomer(ctx, u.Email, u.FirstName, u.LastName, deref(u.Phone))
	if err != nil {
		return nil, fmt.Errorf("create paystack customer: %w", err)
	}
	account, err := s.client.CreateDedicatedAccount(ctx, customer.Code, s.preferredBank)
	if err != nil {
		return nil, fmt.Errorf("create dedicated account: %w", err)
	}
	if account.AccountNumber == "" {
		return nil, errors.New("provider returned an empty account number")
	}
	a := &VirtualAccount{
		UserID: u.ID, Provider: "paystack", CustomerCode: &customer.Code,
		AccountNumber: account.AccountNumber, AccountName: account.AccountName,
		BankName: account.BankName, Status: "active",
	}
	err = s.db.Pool.QueryRow(ctx, `INSERT INTO virtual_accounts
		(user_id, provider, customer_code, account_number, account_name, bank_name, status)
		VALUES ($1, $2, $3, $4, $5, $6, 'active')
		RETURNING id`, a.UserID, a.Provider, a.CustomerCode, a.AccountNumber, a.AccountName, a.BankName).Scan(&a.ID)
	if err != nil {
		return nil, database.MapError(err)
	}
	s.log.Info("provisioned dedicated virtual account", "user_id", u.ID, "bank", a.BankName)
	return a, nil
}

func scanAccount(row pgxRow) (*VirtualAccount, error) {
	var a VirtualAccount
	err := row.Scan(&a.ID, &a.UserID, &a.Provider, &a.CustomerCode, &a.AccountNumber, &a.AccountName, &a.BankName, &a.Status)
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
