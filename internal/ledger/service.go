package ledger

import (
	"context"
	"fmt"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Service posts and reverses ledger transactions.
type Service struct{}

// NewService returns a ledger service.
func NewService() *Service { return &Service{} }

// Post validates and atomically posts a balanced transaction. Account rows are
// locked in deterministic id order to avoid deadlocks. No account may end with a
// negative balance, which enforces "no overspending" at the ledger level.
func (s *Service) Post(ctx context.Context, tx pgx.Tx, req PostRequest) (*Transaction, error) {
	if req.Reference == "" || req.Kind == "" || req.Description == "" {
		return nil, fmt.Errorf("%w: reference, kind and description are required", ErrInvalidPosting)
	}
	if len(req.Postings) < 2 {
		return nil, ErrEmptyPostings
	}

	seen := make(map[uuid.UUID]struct{}, len(req.Postings))
	var debits, credits int64
	for _, p := range req.Postings {
		if p.AccountID == uuid.Nil || p.Amount <= 0 || (p.Direction != Debit && p.Direction != Credit) {
			return nil, ErrInvalidPosting
		}
		if _, ok := seen[p.AccountID]; ok {
			return nil, ErrDuplicateAccount
		}
		seen[p.AccountID] = struct{}{}
		if p.Direction == Debit {
			debits += p.Amount
		} else {
			credits += p.Amount
		}
	}
	if debits != credits {
		return nil, ErrUnbalanced
	}

	ids := make([]uuid.UUID, 0, len(req.Postings))
	for _, p := range req.Postings {
		ids = append(ids, p.AccountID)
	}
	rows, err := tx.Query(ctx, `SELECT id, normal_side, balance FROM ledger_accounts
		WHERE id = ANY($1) ORDER BY id FOR UPDATE`, ids)
	if err != nil {
		return nil, database.MapError(err)
	}
	type state struct {
		normal Direction
		before int64
	}
	accounts := make(map[uuid.UUID]state, len(ids))
	for rows.Next() {
		var id uuid.UUID
		var normal Direction
		var balance int64
		if err := rows.Scan(&id, &normal, &balance); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		accounts[id] = state{normal: normal, before: balance}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}
	if len(accounts) != len(ids) {
		return nil, ErrAccountNotFound
	}

	t := &Transaction{Reference: req.Reference, Kind: req.Kind, Description: req.Description,
		ReversesID: req.Reverses, Entries: make([]Entry, 0, len(req.Postings))}
	err = tx.QueryRow(ctx, `INSERT INTO ledger_transactions (reference, kind, description, reverses_transaction_id)
		VALUES ($1, $2, $3, $4) RETURNING id, created_at, posted_at`,
		req.Reference, req.Kind, req.Description, req.Reverses).Scan(&t.ID, &t.CreatedAt, &t.PostedAt)
	if err != nil {
		return nil, database.MapError(err)
	}

	for _, p := range req.Postings {
		st := accounts[p.AccountID]
		delta := p.Amount
		if p.Direction != st.normal {
			delta = -p.Amount
		}
		after := st.before + delta
		if after < 0 {
			return nil, fmt.Errorf("%w: account %s would hold %d", ErrInsufficientFunds, p.AccountID, after)
		}
		e := Entry{TransactionID: t.ID, AccountID: p.AccountID, Direction: p.Direction,
			AmountKobo: p.Amount, BalanceBefore: st.before, BalanceAfter: after}
		err := tx.QueryRow(ctx, `INSERT INTO ledger_entries
			(transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at`,
			e.TransactionID, e.AccountID, e.Direction, e.AmountKobo, e.BalanceBefore, e.BalanceAfter).
			Scan(&e.ID, &e.CreatedAt)
		if err != nil {
			return nil, database.MapError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE ledger_accounts SET balance = $2 WHERE id = $1`, p.AccountID, after); err != nil {
			return nil, database.MapError(err)
		}
		t.Entries = append(t.Entries, e)
	}
	return t, nil
}

// GetByReference loads a posted transaction and its entries by reference.
func (s *Service) GetByReference(ctx context.Context, q database.Querier, reference string) (*Transaction, error) {
	t := &Transaction{}
	err := q.QueryRow(ctx, `SELECT id, reference, kind, description, reverses_transaction_id, created_at, posted_at
		FROM ledger_transactions WHERE reference = $1`, reference).
		Scan(&t.ID, &t.Reference, &t.Kind, &t.Description, &t.ReversesID, &t.CreatedAt, &t.PostedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	rows, err := q.Query(ctx, `SELECT id, transaction_id, account_id, direction, amount_kobo, balance_before, balance_after, created_at
		FROM ledger_entries WHERE transaction_id = $1 ORDER BY created_at, id`, t.ID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.TransactionID, &e.AccountID, &e.Direction, &e.AmountKobo,
			&e.BalanceBefore, &e.BalanceAfter, &e.CreatedAt); err != nil {
			return nil, database.MapError(err)
		}
		t.Entries = append(t.Entries, e)
	}
	return t, database.MapError(rows.Err())
}

// Reverse posts the exact opposite of an existing transaction. The original is
// never modified.
func (s *Service) Reverse(ctx context.Context, tx pgx.Tx, originalReference, reference, reason string) (*Transaction, error) {
	original, err := s.GetByReference(ctx, tx, originalReference)
	if err != nil {
		return nil, err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ledger_transactions WHERE reverses_transaction_id = $1)`, original.ID).Scan(&exists); err != nil {
		return nil, database.MapError(err)
	}
	if exists {
		return nil, ErrAlreadyReversed
	}
	postings := make([]Posting, 0, len(original.Entries))
	for _, e := range original.Entries {
		dir := Credit
		if e.Direction == Credit {
			dir = Debit
		}
		postings = append(postings, Posting{AccountID: e.AccountID, Direction: dir, Amount: e.AmountKobo})
	}
	return s.Post(ctx, tx, PostRequest{
		Reference: reference, Kind: original.Kind + ".reversal",
		Description: "Reversal of " + originalReference + ": " + reason,
		Reverses:    &original.ID, Postings: postings,
	})
}
