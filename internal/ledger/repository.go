package ledger

import (
	"context"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
)

// StatementEntry is one line of a wallet statement.
type StatementEntry struct {
	EntryID       uuid.UUID `json:"entry_id"`
	TransactionID uuid.UUID `json:"transaction_id"`
	Reference     string    `json:"reference"`
	Kind          string    `json:"kind"`
	Description   string    `json:"description"`
	Direction     Direction `json:"direction"`
	AmountKobo    int64     `json:"amount_kobo"`
	BalanceBefore int64     `json:"balance_before_kobo"`
	BalanceAfter  int64     `json:"balance_after_kobo"`
	CreatedAt     time.Time `json:"created_at"`
}

// Receipt is a transaction receipt scoped to its owning user.
type Receipt struct {
	Entry         StatementEntry `json:"entry"`
	AccountCode   string         `json:"account_code"`
	AccountName   string         `json:"account_name"`
	WalletID      uuid.UUID      `json:"wallet_id"`
	WalletType    string         `json:"wallet_type"`
	UserID        uuid.UUID      `json:"user_id"`
	TransactionAt time.Time      `json:"transaction_at"`
}

// ListEntries returns a paged statement for an account, optionally bounded by
// time. Results are newest first.
func ListEntries(ctx context.Context, q database.Querier, accountID uuid.UUID, from, to *time.Time, limit, offset int) ([]StatementEntry, error) {
	rows, err := q.Query(ctx, `SELECT e.id, e.transaction_id, t.reference, t.kind, t.description,
			e.direction, e.amount_kobo, e.balance_before, e.balance_after, e.created_at
		FROM ledger_entries e
		JOIN ledger_transactions t ON t.id = e.transaction_id
		WHERE e.account_id = $1
		  AND ($2::timestamptz IS NULL OR e.created_at >= $2)
		  AND ($3::timestamptz IS NULL OR e.created_at < $3)
		ORDER BY e.created_at DESC, e.id DESC
		LIMIT $4 OFFSET $5`, accountID, from, to, limit, offset)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]StatementEntry, 0, limit)
	for rows.Next() {
		var e StatementEntry
		if err := rows.Scan(&e.EntryID, &e.TransactionID, &e.Reference, &e.Kind, &e.Description,
			&e.Direction, &e.AmountKobo, &e.BalanceBefore, &e.BalanceAfter, &e.CreatedAt); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, e)
	}
	return out, database.MapError(rows.Err())
}

// GetReceiptForUser loads a receipt and enforces ownership through the ledger
// account's owner.
func GetReceiptForUser(ctx context.Context, q database.Querier, entryID, userID uuid.UUID) (*Receipt, error) {
	r := &Receipt{}
	err := q.QueryRow(ctx, `SELECT e.id, e.transaction_id, t.reference, t.kind, t.description,
			e.direction, e.amount_kobo, e.balance_before, e.balance_after, e.created_at,
			a.code, a.name, w.id, w.type, a.owner_id, t.posted_at
		FROM ledger_entries e
		JOIN ledger_transactions t ON t.id = e.transaction_id
		JOIN ledger_accounts a ON a.id = e.account_id
		JOIN wallets w ON w.id = a.wallet_id
		WHERE e.id = $1 AND a.owner_id = $2`, entryID, userID).
		Scan(&r.Entry.EntryID, &r.Entry.TransactionID, &r.Entry.Reference, &r.Entry.Kind, &r.Entry.Description,
			&r.Entry.Direction, &r.Entry.AmountKobo, &r.Entry.BalanceBefore, &r.Entry.BalanceAfter, &r.Entry.CreatedAt,
			&r.AccountCode, &r.AccountName, &r.WalletID, &r.WalletType, &r.UserID, &r.TransactionAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return r, nil
}
