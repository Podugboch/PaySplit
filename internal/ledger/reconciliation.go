package ledger

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
)

// Drift is a mismatch between a stored balance and the sum of posted entries.
type Drift struct {
	Source        string `json:"source"`
	AccountID     string `json:"account_id,omitempty"`
	Code          string `json:"code,omitempty"`
	StoredBalance int64  `json:"stored_balance_kobo"`
	EntryBalance  int64  `json:"entry_balance_kobo"`
	Detail        string `json:"detail,omitempty"`
}

// ReconciliationResult reports ledger integrity.
type ReconciliationResult struct {
	AccountsChecked int     `json:"accounts_checked"`
	EntriesChecked  int     `json:"entries_checked"`
	TotalDebits     int64   `json:"total_debits_kobo"`
	TotalCredits    int64   `json:"total_credits_kobo"`
	Balanced        bool    `json:"balanced"`
	Drifts          []Drift `json:"drifts"`
}

// Reconcile recomputes every account balance from immutable entries and
// compares it with the stored balance, checks global debit/credit equality and
// verifies that wallet projections match their ledger accounts.
func (s *Service) Reconcile(ctx context.Context, q database.Querier) (*ReconciliationResult, error) {
	res := &ReconciliationResult{Balanced: true, Drifts: []Drift{}}

	rows, err := q.Query(ctx, `SELECT a.id, a.code, a.balance,
			COALESCE(SUM(CASE WHEN e.direction = a.normal_side THEN e.amount_kobo ELSE -e.amount_kobo END), 0) AS computed,
			COUNT(e.id)
		FROM ledger_accounts a
		LEFT JOIN ledger_entries e ON e.account_id = a.id
		GROUP BY a.id, a.code, a.balance, a.normal_side
		ORDER BY a.code`)
	if err != nil {
		return nil, database.MapError(err)
	}
	for rows.Next() {
		var id, code string
		var stored, computed int64
		var entries int
		if err := rows.Scan(&id, &code, &stored, &computed, &entries); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		res.AccountsChecked++
		res.EntriesChecked += entries
		if stored != computed {
			res.Balanced = false
			res.Drifts = append(res.Drifts, Drift{
				Source: "ledger_account", AccountID: id, Code: code,
				StoredBalance: stored, EntryBalance: computed,
				Detail: "stored account balance differs from posted entries",
			})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}

	if err := q.QueryRow(ctx, `SELECT
			COALESCE(SUM(amount_kobo) FILTER (WHERE direction = 'debit'), 0),
			COALESCE(SUM(amount_kobo) FILTER (WHERE direction = 'credit'), 0)
		FROM ledger_entries`).Scan(&res.TotalDebits, &res.TotalCredits); err != nil {
		return nil, database.MapError(err)
	}
	if res.TotalDebits != res.TotalCredits {
		res.Balanced = false
		res.Drifts = append(res.Drifts, Drift{
			Source: "global", StoredBalance: res.TotalDebits, EntryBalance: res.TotalCredits,
			Detail: "total debits differ from total credits",
		})
	}

	walletRows, err := q.Query(ctx, `SELECT w.id, w.type, w.available_balance, a.balance
		FROM wallets w JOIN ledger_accounts a ON a.wallet_id = w.id
		WHERE w.available_balance <> a.balance`)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer walletRows.Close()
	for walletRows.Next() {
		var id, typ string
		var projected, ledgerBalance int64
		if err := walletRows.Scan(&id, &typ, &projected, &ledgerBalance); err != nil {
			return nil, database.MapError(err)
		}
		res.Balanced = false
		res.Drifts = append(res.Drifts, Drift{
			Source: "wallet_projection", AccountID: id, Code: typ,
			StoredBalance: projected, EntryBalance: ledgerBalance,
			Detail: "wallet available_balance differs from its ledger account",
		})
	}
	return res, database.MapError(walletRows.Err())
}
