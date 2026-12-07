// Package wallet owns user wallets (collection and savings) and exposes the
// money-movement primitives that other domains compose inside transactions.
package wallet

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Wallet types.
const (
	TypeCollection = "collection"
	TypeSavings    = "savings"
)

// Wallet is a user balance backed one-to-one by a ledger account.
type Wallet struct {
	ID               uuid.UUID `json:"id"`
	UserID           uuid.UUID `json:"user_id"`
	Type             string    `json:"type"`
	Currency         string    `json:"currency"`
	AvailableBalance int64     `json:"available_balance_kobo"`
	ReservedBalance  int64     `json:"reserved_balance_kobo"`
	Version          int64     `json:"version"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Errors returned by the wallet service.
var (
	ErrWalletNotFound            = errors.New("wallet not found")
	ErrInsufficientWalletBalance = errors.New("insufficient wallet balance")
)
