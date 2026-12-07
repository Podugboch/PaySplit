package ledger

import (
	"context"
	"fmt"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
)

// Well-known system account codes.
const (
	AccountPaystackClearing = "ASSET:PAYSTACK_CLEARING"
	AccountPayoutPayable    = "LIABILITY:PAYOUT_PAYABLE"
	AccountPayoutFees       = "EXPENSE:PAYOUT_FEES"
	AccountFeeIncome        = "REVENUE:FEE_INCOME"
	AccountOpeningEquity    = "EQUITY:OPENING_BALANCE"
)

// WalletAccountCode returns the ledger account code for a wallet.
func WalletAccountCode(walletID uuid.UUID) string {
	return "LIABILITY:WALLET:" + walletID.String()
}

type systemAccount struct {
	code, name string
	typ        AccountType
}

var systemAccounts = []systemAccount{
	{AccountPaystackClearing, "Paystack clearing", Asset},
	{AccountPayoutPayable, "Payouts payable", Liability},
	{AccountPayoutFees, "Payout provider fees", Expense},
	{AccountFeeIncome, "Fee income", Revenue},
	{AccountOpeningEquity, "Opening balance equity", Equity},
}

// SeedSystemAccounts idempotently creates the chart-of-accounts entries used by
// the payment flows. It is safe to call on every process start.
func SeedSystemAccounts(ctx context.Context, q database.Querier) error {
	for _, a := range systemAccounts {
		_, err := q.Exec(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side)
			VALUES ($1, $2, $3, $4) ON CONFLICT (code) DO NOTHING`,
			a.code, a.name, a.typ, NormalSide(a.typ))
		if err != nil {
			return database.MapError(err)
		}
	}
	return nil
}

// GetAccountByCode loads one account by its unique code.
func GetAccountByCode(ctx context.Context, q database.Querier, code string) (*Account, error) {
	a := &Account{}
	err := q.QueryRow(ctx, `SELECT id, code, name, type, normal_side, owner_id, wallet_id, balance, created_at
		FROM ledger_accounts WHERE code = $1`, code).
		Scan(&a.ID, &a.Code, &a.Name, &a.Type, &a.NormalSide, &a.OwnerID, &a.WalletID, &a.Balance, &a.CreatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return a, nil
}

// AccountIDByCode is a convenience lookup that fails loudly for missing system
// accounts (they are seeded at startup).
func AccountIDByCode(ctx context.Context, q database.Querier, code string) (uuid.UUID, error) {
	a, err := GetAccountByCode(ctx, q, code)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ledger account %q: %w", code, err)
	}
	return a.ID, nil
}
