package wallet

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists wallets.
type Repository struct{}

// NewRepository returns a wallet repository.
func NewRepository() *Repository { return &Repository{} }

const walletColumns = `id, user_id, type, currency, available_balance, reserved_balance, version, created_at, updated_at`

func scanWallet(row pgx.Row) (*Wallet, error) {
	var w Wallet
	err := row.Scan(&w.ID, &w.UserID, &w.Type, &w.Currency, &w.AvailableBalance,
		&w.ReservedBalance, &w.Version, &w.CreatedAt, &w.UpdatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &w, nil
}

// Create inserts a wallet, returning the existing one on conflict.
func (r *Repository) Create(ctx context.Context, q database.Querier, userID uuid.UUID, typ string) (*Wallet, error) {
	w, err := scanWallet(q.QueryRow(ctx, `INSERT INTO wallets (user_id, type) VALUES ($1, $2)
		ON CONFLICT (user_id, type) DO UPDATE SET updated_at = wallets.updated_at
		RETURNING `+walletColumns, userID, typ))
	if err != nil {
		return nil, err
	}
	return w, nil
}

// GetByID loads a wallet by id.
func (r *Repository) GetByID(ctx context.Context, q database.Querier, id uuid.UUID) (*Wallet, error) {
	return scanWallet(q.QueryRow(ctx, `SELECT `+walletColumns+` FROM wallets WHERE id = $1`, id))
}

// GetForUser loads a wallet enforcing ownership.
func (r *Repository) GetForUser(ctx context.Context, q database.Querier, id, userID uuid.UUID) (*Wallet, error) {
	return scanWallet(q.QueryRow(ctx, `SELECT `+walletColumns+` FROM wallets WHERE id = $1 AND user_id = $2`, id, userID))
}

// GetByUserAndType loads one of a user's wallets.
func (r *Repository) GetByUserAndType(ctx context.Context, q database.Querier, userID uuid.UUID, typ string) (*Wallet, error) {
	return scanWallet(q.QueryRow(ctx, `SELECT `+walletColumns+` FROM wallets WHERE user_id = $1 AND type = $2`, userID, typ))
}

// GetByUserAndTypeForUpdate locks one of a user's wallets for the duration of
// the transaction.
func (r *Repository) GetByUserAndTypeForUpdate(ctx context.Context, q database.Querier, userID uuid.UUID, typ string) (*Wallet, error) {
	return scanWallet(q.QueryRow(ctx, `SELECT `+walletColumns+` FROM wallets WHERE user_id = $1 AND type = $2 FOR UPDATE`, userID, typ))
}

// ListByUser returns all wallets, collection first.
func (r *Repository) ListByUser(ctx context.Context, q database.Querier, userID uuid.UUID) ([]Wallet, error) {
	rows, err := q.Query(ctx, `SELECT `+walletColumns+` FROM wallets WHERE user_id = $1
		ORDER BY CASE type WHEN 'collection' THEN 0 ELSE 1 END`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Wallet, 0)
	for rows.Next() {
		w, err := scanWallet(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, database.MapError(rows.Err())
}

// AdjustProjection atomically applies a signed delta to available_balance. The
// guard clause makes overspending impossible even if a caller bypasses the
// ledger.
func (r *Repository) AdjustProjection(ctx context.Context, q database.Querier, id uuid.UUID, delta int64) error {
	tag, err := q.Exec(ctx, `UPDATE wallets
		SET available_balance = available_balance + $2, version = version + 1, updated_at = now()
		WHERE id = $1 AND available_balance + $2 >= 0`, id, delta)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrInsufficientWalletBalance
	}
	return nil
}

// LedgerAccountID returns the ledger account backing a wallet.
func (r *Repository) LedgerAccountID(ctx context.Context, q database.Querier, walletID uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `SELECT id FROM ledger_accounts WHERE wallet_id = $1`, walletID).Scan(&id)
	return id, database.MapError(err)
}

// CreateLedgerAccount inserts the liability account for a wallet.
func (r *Repository) CreateLedgerAccount(ctx context.Context, q database.Querier, wallet *Wallet, code string) error {
	_, err := q.Exec(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side, owner_id, wallet_id)
		VALUES ($1, $2, 'liability', 'credit', $3, $4)
		ON CONFLICT (code) DO NOTHING`,
		code, "Wallet "+wallet.Type+" "+wallet.ID.String(), wallet.UserID, wallet.ID)
	return database.MapError(err)
}
