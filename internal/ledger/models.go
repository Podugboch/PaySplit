// Package ledger implements an append-only double-entry ledger in integer
// kobo. Every account balance is the sum of its posted entries; corrections are
// made with reversal transactions.
package ledger

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Direction is a ledger entry side.
type Direction string

// Ledger directions.
const (
	Debit  Direction = "debit"
	Credit Direction = "credit"
)

// AccountType is one of the five double-entry account classes.
type AccountType string

// Account types.
const (
	Asset     AccountType = "asset"
	Liability AccountType = "liability"
	Equity    AccountType = "equity"
	Revenue   AccountType = "revenue"
	Expense   AccountType = "expense"
)

// NormalSide returns the side on which an account type increases.
func NormalSide(t AccountType) Direction {
	switch t {
	case Asset, Expense:
		return Debit
	default:
		return Credit
	}
}

// Account is a ledger account. Balance is expressed in normal-side terms.
type Account struct {
	ID         uuid.UUID   `json:"id"`
	Code       string      `json:"code"`
	Name       string      `json:"name"`
	Type       AccountType `json:"type"`
	NormalSide Direction   `json:"normal_side"`
	OwnerID    *uuid.UUID  `json:"owner_id,omitempty"`
	WalletID   *uuid.UUID  `json:"wallet_id,omitempty"`
	Balance    int64       `json:"balance_kobo"`
	CreatedAt  time.Time   `json:"created_at"`
}

// Entry is one side of a posted transaction.
type Entry struct {
	ID            uuid.UUID `json:"id"`
	TransactionID uuid.UUID `json:"transaction_id"`
	AccountID     uuid.UUID `json:"account_id"`
	Direction     Direction `json:"direction"`
	AmountKobo    int64     `json:"amount_kobo"`
	BalanceBefore int64     `json:"balance_before_kobo"`
	BalanceAfter  int64     `json:"balance_after_kobo"`
	CreatedAt     time.Time `json:"created_at"`
}

// Transaction is a balanced group of entries.
type Transaction struct {
	ID          uuid.UUID  `json:"id"`
	Reference   string     `json:"reference"`
	Kind        string     `json:"kind"`
	Description string     `json:"description"`
	ReversesID  *uuid.UUID `json:"reverses_transaction_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	PostedAt    time.Time  `json:"posted_at"`
	Entries     []Entry    `json:"entries,omitempty"`
}

// Posting is an instruction to debit or credit one account.
type Posting struct {
	AccountID uuid.UUID
	Direction Direction
	Amount    int64
}

// PostRequest describes a balanced ledger transaction.
type PostRequest struct {
	Reference   string
	Kind        string
	Description string
	Reverses    *uuid.UUID
	Postings    []Posting
}

// Ledger domain errors.
var (
	ErrUnbalanced        = errors.New("ledger: debits and credits do not balance")
	ErrAccountNotFound   = errors.New("ledger: account not found")
	ErrInsufficientFunds = errors.New("ledger: insufficient funds")
	ErrDuplicateAccount  = errors.New("ledger: account appears more than once in a transaction")
	ErrEmptyPostings     = errors.New("ledger: a transaction needs at least two postings")
	ErrInvalidPosting    = errors.New("ledger: invalid posting")
	ErrAlreadyReversed   = errors.New("ledger: transaction already reversed")
)
