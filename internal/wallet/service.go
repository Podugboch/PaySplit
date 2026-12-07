package wallet

import (
	"context"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Service orchestrates wallets and their ledger accounts.
type Service struct {
	db     *database.DB
	repo   *Repository
	ledger *ledger.Service
}

// NewService builds the wallet service.
func NewService(db *database.DB, repo *Repository, ledgerSvc *ledger.Service) *Service {
	return &Service{db: db, repo: repo, ledger: ledgerSvc}
}

// Provision creates a user's collection and savings wallets plus their ledger
// accounts. It is idempotent and runs inside the registration transaction.
func (s *Service) Provision(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	if err := ledger.SeedSystemAccounts(ctx, tx); err != nil {
		return err
	}
	for _, typ := range []string{TypeCollection, TypeSavings} {
		w, err := s.repo.Create(ctx, tx, userID, typ)
		if err != nil {
			return err
		}
		if err := s.repo.CreateLedgerAccount(ctx, tx, w, ledger.WalletAccountCode(w.ID)); err != nil {
			return err
		}
	}
	return nil
}

// List returns the authenticated user's wallets.
func (s *Service) List(ctx context.Context, userID uuid.UUID) ([]Wallet, error) {
	return s.repo.ListByUser(ctx, s.db.Pool, userID)
}

// Get returns one wallet enforcing ownership.
func (s *Service) Get(ctx context.Context, userID, walletID uuid.UUID) (*Wallet, error) {
	w, err := s.repo.GetForUser(ctx, s.db.Pool, walletID, userID)
	if err != nil {
		if err == database.ErrNotFound {
			return nil, ErrWalletNotFound
		}
		return nil, err
	}
	return w, nil
}

// GetByType returns one of a user's wallets.
func (s *Service) GetByType(ctx context.Context, q database.Querier, userID uuid.UUID, typ string) (*Wallet, error) {
	return s.repo.GetByUserAndType(ctx, q, userID, typ)
}

// CreditDeposit records an incoming salary deposit: debit provider clearing,
// credit the collection wallet.
func (s *Service) CreditDeposit(ctx context.Context, tx pgx.Tx, walletID uuid.UUID, amount int64, reference, description string) (*ledger.Transaction, error) {
	walletAccount, err := s.repo.LedgerAccountID(ctx, tx, walletID)
	if err != nil {
		return nil, err
	}
	clearing, err := ledger.AccountIDByCode(ctx, tx, ledger.AccountPaystackClearing)
	if err != nil {
		return nil, err
	}
	t, err := s.ledger.Post(ctx, tx, ledger.PostRequest{
		Reference: reference, Kind: "deposit", Description: description,
		Postings: []ledger.Posting{
			{AccountID: clearing, Direction: ledger.Debit, Amount: amount},
			{AccountID: walletAccount, Direction: ledger.Credit, Amount: amount},
		},
	})
	if err != nil {
		return nil, err
	}
	if err := s.repo.AdjustProjection(ctx, tx, walletID, amount); err != nil {
		return nil, err
	}
	return t, nil
}

// Transfer moves funds between two wallets of the same user (e.g. collection to
// savings).
func (s *Service) Transfer(ctx context.Context, tx pgx.Tx, fromWalletID, toWalletID uuid.UUID, amount int64, reference, description string) (*ledger.Transaction, error) {
	from, err := s.repo.LedgerAccountID(ctx, tx, fromWalletID)
	if err != nil {
		return nil, err
	}
	to, err := s.repo.LedgerAccountID(ctx, tx, toWalletID)
	if err != nil {
		return nil, err
	}
	t, err := s.ledger.Post(ctx, tx, ledger.PostRequest{
		Reference: reference, Kind: "allocation", Description: description,
		Postings: []ledger.Posting{
			{AccountID: from, Direction: ledger.Debit, Amount: amount},
			{AccountID: to, Direction: ledger.Credit, Amount: amount},
		},
	})
	if err != nil {
		return nil, err
	}
	if err := s.repo.AdjustProjection(ctx, tx, fromWalletID, -amount); err != nil {
		return nil, err
	}
	if err := s.repo.AdjustProjection(ctx, tx, toWalletID, amount); err != nil {
		return nil, err
	}
	return t, nil
}

// DebitForPayout reserves funds for an outgoing transfer by moving them from
// the wallet to payouts payable.
func (s *Service) DebitForPayout(ctx context.Context, tx pgx.Tx, walletID uuid.UUID, amount int64, reference, description string) (*ledger.Transaction, error) {
	walletAccount, err := s.repo.LedgerAccountID(ctx, tx, walletID)
	if err != nil {
		return nil, err
	}
	payable, err := ledger.AccountIDByCode(ctx, tx, ledger.AccountPayoutPayable)
	if err != nil {
		return nil, err
	}
	t, err := s.ledger.Post(ctx, tx, ledger.PostRequest{
		Reference: reference, Kind: "payout_reserve", Description: description,
		Postings: []ledger.Posting{
			{AccountID: walletAccount, Direction: ledger.Debit, Amount: amount},
			{AccountID: payable, Direction: ledger.Credit, Amount: amount},
		},
	})
	if err != nil {
		return nil, err
	}
	if err := s.repo.AdjustProjection(ctx, tx, walletID, -amount); err != nil {
		return nil, err
	}
	return t, nil
}

// SettlePayout records a successful provider transfer: payouts payable is
// cleared against provider clearing.
func (s *Service) SettlePayout(ctx context.Context, tx pgx.Tx, amount int64, reference, description string) (*ledger.Transaction, error) {
	payable, err := ledger.AccountIDByCode(ctx, tx, ledger.AccountPayoutPayable)
	if err != nil {
		return nil, err
	}
	clearing, err := ledger.AccountIDByCode(ctx, tx, ledger.AccountPaystackClearing)
	if err != nil {
		return nil, err
	}
	return s.ledger.Post(ctx, tx, ledger.PostRequest{
		Reference: reference, Kind: "payout_settle", Description: description,
		Postings: []ledger.Posting{
			{AccountID: payable, Direction: ledger.Debit, Amount: amount},
			{AccountID: clearing, Direction: ledger.Credit, Amount: amount},
		},
	})
}

// ReversePayout returns reserved funds to a wallet after a failed transfer.
func (s *Service) ReversePayout(ctx context.Context, tx pgx.Tx, walletID uuid.UUID, amount int64, reference, description string) (*ledger.Transaction, error) {
	walletAccount, err := s.repo.LedgerAccountID(ctx, tx, walletID)
	if err != nil {
		return nil, err
	}
	payable, err := ledger.AccountIDByCode(ctx, tx, ledger.AccountPayoutPayable)
	if err != nil {
		return nil, err
	}
	t, err := s.ledger.Post(ctx, tx, ledger.PostRequest{
		Reference: reference, Kind: "payout_reversal", Description: description,
		Postings: []ledger.Posting{
			{AccountID: payable, Direction: ledger.Debit, Amount: amount},
			{AccountID: walletAccount, Direction: ledger.Credit, Amount: amount},
		},
	})
	if err != nil {
		return nil, err
	}
	if err := s.repo.AdjustProjection(ctx, tx, walletID, amount); err != nil {
		return nil, err
	}
	return t, nil
}

// ReverseDepositCredit posts the compensating ledger entry for a
// verified incoming-deposit reversal: debit the wallet account, credit
// provider clearing (mirroring CreditDeposit's clearing account), and
// reduce the available projection by amount. The caller must ensure
// amount <= current available balance (partial reversals debit only
// what is still there; the remainder is provenance deficit, handled by
// the salaryid layer — never by overdrawing this projection).
func (s *Service) ReverseDepositCredit(ctx context.Context, tx pgx.Tx, walletID uuid.UUID, amount int64, reference, description string) (*ledger.Transaction, error) {
	walletAccount, err := s.repo.LedgerAccountID(ctx, tx, walletID)
	if err != nil {
		return nil, err
	}
	clearing, err := ledger.AccountIDByCode(ctx, tx, ledger.AccountPaystackClearing)
	if err != nil {
		return nil, err
	}
	t, err := s.ledger.Post(ctx, tx, ledger.PostRequest{
		Reference: reference, Kind: "deposit_reversal", Description: description,
		Postings: []ledger.Posting{
			{AccountID: walletAccount, Direction: ledger.Debit, Amount: amount},
			{AccountID: clearing, Direction: ledger.Credit, Amount: amount},
		},
	})
	if err != nil {
		return nil, err
	}
	if err := s.repo.AdjustProjection(ctx, tx, walletID, -amount); err != nil {
		return nil, err
	}
	return t, nil
}

// Statement returns the wallet's ledger statement after an ownership check.
func (s *Service) Statement(ctx context.Context, userID, walletID uuid.UUID, from, to *time.Time, limit, offset int) ([]ledger.StatementEntry, error) {
	w, err := s.Get(ctx, userID, walletID)
	if err != nil {
		return nil, err
	}
	accountID, err := s.repo.LedgerAccountID(ctx, s.db.Pool, w.ID)
	if err != nil {
		return nil, err
	}
	return ledger.ListEntries(ctx, s.db.Pool, accountID, from, to, limit, offset)
}

// Receipt returns a receipt for an entry after verifying it belongs to the
// user's wallet.
func (s *Service) Receipt(ctx context.Context, userID, walletID, entryID uuid.UUID) (*ledger.Receipt, error) {
	if _, err := s.Get(ctx, userID, walletID); err != nil {
		return nil, err
	}
	r, err := ledger.GetReceiptForUser(ctx, s.db.Pool, entryID, userID)
	if err != nil {
		return nil, err
	}
	if r.WalletID != walletID {
		return nil, database.ErrNotFound
	}
	return r, nil
}

// CollectionWalletForUpdate locks and loads a user's collection wallet.
func (s *Service) CollectionWalletForUpdate(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (*Wallet, error) {
	return s.repo.GetByUserAndTypeForUpdate(ctx, tx, userID, TypeCollection)
}
