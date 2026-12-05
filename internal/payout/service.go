package payout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Podugboch/PaySplit/internal/beneficiary"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/notification"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/split"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/Podugboch/PaySplit/internal/wallet"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Job types produced by the payout domain.
const (
	JobProcessSalaryDeposit = "process_salary_deposit"
	JobProcessPayout        = "process_payout"
	JobSendNotification     = "send_notification"
)

// Provider is the transfer subset of Paystack.
type Provider interface {
	InitiateTransfer(ctx context.Context, recipientCode string, amount int64, reason, reference string) (*paystack.Transfer, error)
	VerifyTransfer(ctx context.Context, reference string) (*paystack.Transfer, error)
}

// Enqueuer persists background jobs (implemented by worker.Queue).
type Enqueuer interface {
	Enqueue(ctx context.Context, q database.Querier, jobType string, payload any, runAt time.Time) error
}

// Deps wires the payout service.
type Deps struct {
	DB            *database.DB
	Repo          *Repository
	Users         *user.Repository
	Beneficiaries *beneficiary.Repository
	Wallets       *wallet.Service
	Ledger        *ledger.Service
	SplitExec     *split.ExecutionService
	SplitRepo     *split.ExecutionRepository
	Notifications *notification.Service
	Provider      Provider
	Queue         Enqueuer
	Limits        kyc.Limits
	Log           *slog.Logger
}

// Service implements deposit processing and payout lifecycle.
type Service struct {
	db            *database.DB
	repo          *Repository
	users         *user.Repository
	beneficiaries *beneficiary.Repository
	wallets       *wallet.Service
	ledger        *ledger.Service
	splitExec     *split.ExecutionService
	splitRepo     *split.ExecutionRepository
	notifications *notification.Service
	provider      Provider
	queue         Enqueuer
	limits        kyc.Limits
	log           *slog.Logger
}

// NewService builds the payout service.
func NewService(d Deps) *Service {
	return &Service{
		db: d.DB, repo: d.Repo, users: d.Users, beneficiaries: d.Beneficiaries,
		wallets: d.Wallets, ledger: d.Ledger, splitExec: d.SplitExec, splitRepo: d.SplitRepo,
		notifications: d.Notifications, provider: d.Provider, queue: d.Queue, limits: d.Limits, log: d.Log,
	}
}

// RecordDeposit stores an incoming salary deposit and enqueues processing. It
// is idempotent per provider reference.
func (s *Service) RecordDeposit(ctx context.Context, userID uuid.UUID, amount int64, providerRef string, paidAt *time.Time, raw json.RawMessage) (bool, error) {
	created := false
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		d := &SalaryDeposit{UserID: userID, AmountKobo: amount, Provider: "paystack", ProviderReference: providerRef, PaidAt: paidAt}
		var err error
		created, err = s.repo.CreateDeposit(ctx, tx, d, raw)
		if err != nil || !created {
			return err
		}
		if s.queue != nil {
			return s.queue.Enqueue(ctx, tx, JobProcessSalaryDeposit, map[string]any{"deposit_id": d.ID}, time.Now())
		}
		return nil
	})
	return created, err
}

// ProcessSalaryDeposit credits a deposit to the collection wallet and executes
// the split exactly once. The deposit row lock plus unique execution per
// deposit prevent duplicate execution across concurrent workers.
func (s *Service) ProcessSalaryDeposit(ctx context.Context, depositID uuid.UUID) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		d, err := s.repo.GetDepositForUpdate(ctx, tx, depositID)
		if err != nil {
			return err
		}
		if d.Status == "processed" || d.Status == "failed" {
			return nil // already handled
		}
		u, err := s.users.GetByID(ctx, tx, d.UserID)
		if err != nil {
			return err
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, d.UserID)
		if err != nil {
			return err
		}
		if _, err := s.wallets.CreditDeposit(ctx, tx, collection.ID, d.AmountKobo,
			"deposit:"+d.ID.String(), "Salary deposit "+d.ProviderReference); err != nil {
			return err
		}
		if err := s.repo.SetDepositStatus(ctx, tx, d.ID, "processing"); err != nil {
			return err
		}

		exec, allocs, err := s.splitExec.Execute(ctx, tx, split.ExecuteInput{
			UserID: d.UserID, AmountKobo: d.AmountKobo, Source: "webhook",
			SalaryDepositID: &d.ID, Reference: "split:" + d.ID.String(),
		})
		if err != nil {
			if isBusinessSplitError(err) {
				s.log.Warn("split could not be executed; funds remain in collection wallet",
					"user_id", d.UserID, "deposit_id", d.ID, "error", err)
				if nerr := s.notifications.EnqueuePayoutResult(ctx, tx, u, d.AmountKobo,
					"deposit "+d.ProviderReference, "failed", "Your split rules could not be applied. The funds are in your collection wallet."); nerr != nil {
					s.log.Error("enqueue split failure notification", "error", nerr)
				}
				return s.repo.SetDepositStatus(ctx, tx, d.ID, "processed")
			}
			return err
		}

		if err := s.createPayouts(ctx, tx, u, collection.ID, exec, allocs); err != nil {
			return err
		}
		if err := s.splitRepo.RefreshExecutionStatus(ctx, tx, exec.ID); err != nil {
			return err
		}
		if err := s.notifications.EnqueueSplitResult(ctx, tx, u, exec); err != nil {
			s.log.Error("enqueue split notification", "error", err)
		}
		return s.repo.SetDepositStatus(ctx, tx, d.ID, "processed")
	})
}

// ExecuteManual runs a split against the collection wallet's existing balance.
func (s *Service) ExecuteManual(ctx context.Context, userID uuid.UUID, amount int64) (*split.Execution, error) {
	return s.execute(ctx, userID, amount, "manual")
}

// ExecuteScheduled runs a split triggered by a pay-cycle schedule.
func (s *Service) ExecuteScheduled(ctx context.Context, userID uuid.UUID, amount int64) (*split.Execution, error) {
	return s.execute(ctx, userID, amount, "scheduled")
}

func (s *Service) execute(ctx context.Context, userID uuid.UUID, amount int64, source string) (*split.Execution, error) {
	var exec *split.Execution
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		u, err := s.users.GetByID(ctx, tx, userID)
		if err != nil {
			return err
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, userID)
		if err != nil {
			return err
		}
		if collection.AvailableBalance < amount {
			return wallet.ErrInsufficientWalletBalance
		}
		e, allocs, err := s.splitExec.Execute(ctx, tx, split.ExecuteInput{
			UserID: userID, AmountKobo: amount, Source: source,
			Reference: "split:" + source + ":" + uuid.NewString(),
		})
		if err != nil {
			return err
		}
		if err := s.createPayouts(ctx, tx, u, collection.ID, e, allocs); err != nil {
			return err
		}
		if err := s.splitRepo.RefreshExecutionStatus(ctx, tx, e.ID); err != nil {
			return err
		}
		if err := s.notifications.EnqueueSplitResult(ctx, tx, u, e); err != nil {
			s.log.Error("enqueue split notification", "error", err)
		}
		exec = e
		return nil
	})
	if err != nil {
		return nil, err
	}
	return exec, nil
}

// createPayouts turns payout allocations into funded payout rows. KYC limits
// and wallet balance are enforced per allocation; a failing allocation is
// marked failed without blocking the others.
func (s *Service) createPayouts(ctx context.Context, tx pgx.Tx, u *user.User, collectionWalletID uuid.UUID, exec *split.Execution, allocs []split.Allocation) error {
	now := time.Now().UTC()
	startOfDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	daily, err := s.repo.SumForUserSince(ctx, tx, u.ID, startOfDay)
	if err != nil {
		return err
	}
	for i := range allocs {
		a := &allocs[i]
		if a.Kind != split.AllocationPayout || a.Status != split.AllocationPending {
			continue
		}
		fail := func(reason string) error {
			if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, a.ID, split.AllocationFailed, &reason); err != nil {
				return err
			}
			if err := s.notifications.EnqueuePayoutResult(ctx, tx, u, a.AmountKobo, "allocation "+a.ID.String(), "failed", reason); err != nil {
				s.log.Error("enqueue payout failure notification", "error", err)
			}
			return nil
		}
		if err := s.limits.CheckPayout(u.KYCTier, a.AmountKobo, daily); err != nil {
			if ferr := fail("This payout exceeds your KYC tier limit."); ferr != nil {
				return ferr
			}
			continue
		}
		if a.BeneficiaryID == nil {
			if ferr := fail("The payout destination no longer exists."); ferr != nil {
				return ferr
			}
			continue
		}
		b, err := s.beneficiaries.GetByID(ctx, tx, *a.BeneficiaryID)
		if err != nil || b.RecipientCode == nil {
			if ferr := fail("The payout destination is not available."); ferr != nil {
				return ferr
			}
			continue
		}
		p := &Payout{
			UserID: u.ID, ExecutionID: exec.ID, AllocationID: a.ID, BeneficiaryID: b.ID,
			AmountKobo: a.AmountKobo, Reference: "payout:" + a.ID.String(), Provider: "paystack",
			RecipientCode: *b.RecipientCode, Status: StatusPending,
		}
		if err := s.repo.CreatePayout(ctx, tx, p); err != nil {
			return err
		}
		if _, err := s.wallets.DebitForPayout(ctx, tx, collectionWalletID, p.AmountKobo,
			"payout_reserve:"+p.ID.String(), "Payout reserve "+p.Reference); err != nil {
			if errors.Is(err, wallet.ErrInsufficientWalletBalance) || errors.Is(err, ledger.ErrInsufficientFunds) {
				if ferr := fail("Insufficient wallet balance for this payout."); ferr != nil {
					return ferr
				}
				continue
			}
			return err
		}
		if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, a.ID, split.AllocationProcessing, nil); err != nil {
			return err
		}
		daily += p.AmountKobo
		if s.queue != nil {
			if err := s.queue.Enqueue(ctx, tx, JobProcessPayout, map[string]any{"payout_id": p.ID}, time.Now()); err != nil {
				return err
			}
		}
	}
	return nil
}

// ProcessPayout sends one payout to the provider. The payout row is claimed
// under a lock, the provider call happens outside a transaction, and the
// final ledger update is idempotent.
func (s *Service) ProcessPayout(ctx context.Context, payoutID uuid.UUID) error {
	if s.provider == nil {
		return ErrProviderUnavailable
	}
	var p *Payout
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		p, err = s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if p.Status != StatusPending {
			return nil
		}
		return s.repo.MarkProcessing(ctx, tx, payoutID)
	})
	if err != nil || p == nil || p.Status != StatusPending {
		return err
	}

	transfer, err := s.provider.InitiateTransfer(ctx, p.RecipientCode, p.AmountKobo,
		"PaySplit transfer "+p.Reference, p.Reference)
	if err != nil {
		// The request may have reached Paystack before the connection failed;
		// the unique reference makes verification safe.
		if t, verr := s.provider.VerifyTransfer(ctx, p.Reference); verr == nil {
			transfer, err = t, nil
		}
	}
	if err != nil {
		s.log.Error("transfer initiation failed", "payout_id", p.ID, "provider_error", providerErrorSummary(err))
		return s.failPayout(ctx, payoutID, "The transfer provider rejected the request.")
	}
	var code, ref *string
	if transfer.TransferCode != "" {
		code = &transfer.TransferCode
	}
	if transfer.Reference != "" {
		ref = &transfer.Reference
	}
	switch transfer.Status {
	case "success":
		return s.completePayout(ctx, payoutID, code, ref)
	case "failed", "reversed":
		return s.failPayout(ctx, payoutID, "The transfer was rejected by the provider.")
	default:
		// pending/otp: keep processing; the reconciliation loop finalizes it.
		_ = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return s.repo.SetStatus(ctx, tx, payoutID, StatusProcessing, code, ref, nil)
		})
		return nil
	}
}

func (s *Service) completePayout(ctx context.Context, payoutID uuid.UUID, transferCode, providerRef *string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if p.Status == StatusSuccess {
			return nil
		}
		if p.Status == StatusFailed || p.Status == StatusReversed {
			s.log.Error("provider reports success for an already-failed payout; manual reconciliation required",
				"payout_id", p.ID, "status", p.Status)
			return nil
		}
		if _, err := s.wallets.SettlePayout(ctx, tx, p.AmountKobo,
			"payout_settle:"+p.ID.String(), "Payout settlement "+p.Reference); err != nil {
			return err
		}
		if err := s.repo.SetStatus(ctx, tx, payoutID, StatusSuccess, transferCode, providerRef, nil); err != nil {
			return err
		}
		if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, p.AllocationID, split.AllocationSucceeded, nil); err != nil {
			return err
		}
		if err := s.splitRepo.RefreshExecutionStatus(ctx, tx, p.ExecutionID); err != nil {
			return err
		}
		if u, err := s.users.GetByID(ctx, tx, p.UserID); err == nil {
			if err := s.notifications.EnqueuePayoutResult(ctx, tx, u, p.AmountKobo, p.Reference, "successful", ""); err != nil {
				s.log.Error("enqueue payout success notification", "error", err)
			}
		}
		return nil
	})
}

func (s *Service) failPayout(ctx context.Context, payoutID uuid.UUID, reason string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if p.Status == StatusFailed {
			return nil
		}
		if p.Status == StatusSuccess {
			s.log.Error("cannot fail an already-successful payout", "payout_id", p.ID)
			return nil
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if _, err := s.wallets.ReversePayout(ctx, tx, collection.ID, p.AmountKobo,
			"payout_reversal:"+p.ID.String(), "Payout failed "+p.Reference); err != nil {
			return err
		}
		if err := s.repo.SetStatus(ctx, tx, payoutID, StatusFailed, nil, nil, &reason); err != nil {
			return err
		}
		if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, p.AllocationID, split.AllocationFailed, &reason); err != nil {
			return err
		}
		if err := s.splitRepo.RefreshExecutionStatus(ctx, tx, p.ExecutionID); err != nil {
			return err
		}
		if u, err := s.users.GetByID(ctx, tx, p.UserID); err == nil {
			if err := s.notifications.EnqueuePayoutResult(ctx, tx, u, p.AmountKobo, p.Reference, "failed", reason); err != nil {
				s.log.Error("enqueue payout failure notification", "error", err)
			}
		}
		return nil
	})
}

// RetryPayout re-reserves funds for a failed payout and enqueues a new attempt.
func (s *Service) RetryPayout(ctx context.Context, userID, payoutID uuid.UUID) (*Payout, error) {
	var out *Payout
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Lock first, then check state: a concurrent retry may have already
		// re-reserved the funds between an unlocked read and this transaction.
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil || p.UserID != userID {
			return ErrPayoutNotFound
		}
		if p.Status != StatusFailed {
			return ErrPayoutNotRetryable
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, userID)
		if err != nil {
			return err
		}
		if collection.AvailableBalance < p.AmountKobo {
			return wallet.ErrInsufficientWalletBalance
		}
		u, err := s.users.GetByID(ctx, tx, userID)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		startOfDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		daily, err := s.repo.SumForUserSince(ctx, tx, userID, startOfDay)
		if err != nil {
			return err
		}
		if err := s.limits.CheckPayout(u.KYCTier, p.AmountKobo, daily); err != nil {
			return err
		}
		if _, err := s.wallets.DebitForPayout(ctx, tx, collection.ID, p.AmountKobo,
			fmt.Sprintf("payout_reserve_retry:%s:%d", p.ID, p.Attempts+1), "Payout retry "+p.Reference); err != nil {
			return err
		}
		if err := s.repo.SetStatus(ctx, tx, p.ID, StatusPending, nil, nil, nil); err != nil {
			return err
		}
		if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, p.AllocationID, split.AllocationProcessing, nil); err != nil {
			return err
		}
		if err := s.splitRepo.RefreshExecutionStatus(ctx, tx, p.ExecutionID); err != nil {
			return err
		}
		if s.queue != nil {
			if err := s.queue.Enqueue(ctx, tx, JobProcessPayout, map[string]any{"payout_id": p.ID}, time.Now()); err != nil {
				return err
			}
		}
		out = p
		return nil
	})
	return out, err
}

// HandleTransferEvent applies a signed Paystack transfer webhook.
func (s *Service) HandleTransferEvent(ctx context.Context, reference, status, reason string) error {
	p, err := s.repo.GetByReference(ctx, s.db.Pool, reference)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil
		}
		return err
	}
	switch status {
	case "success":
		return s.completePayout(ctx, p.ID, nil, nil)
	case "failed":
		return s.failPayout(ctx, p.ID, "The transfer was rejected by the provider.")
	case "reversed":
		return s.reverseSuccessfulPayout(ctx, p.ID, reason)
	default:
		return nil
	}
}

// reverseSuccessfulPayout handles a provider reversal of an already-settled
// transfer using reversal ledger entries, never destructive updates.
func (s *Service) reverseSuccessfulPayout(ctx context.Context, payoutID uuid.UUID, reason string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if p.Status != StatusSuccess {
			return s.failPayoutTx(ctx, tx, p, "The transfer was reversed by the provider.")
		}
		if _, err := s.ledger.Reverse(ctx, tx, "payout_settle:"+p.ID.String(),
			"payout_settle_reversal:"+p.ID.String(), "provider reversal: "+reason); err != nil && !errors.Is(err, ledger.ErrAlreadyReversed) {
			return err
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if _, err := s.wallets.ReversePayout(ctx, tx, collection.ID, p.AmountKobo,
			"payout_reversal:"+p.ID.String(), "Payout reversed "+p.Reference); err != nil {
			return err
		}
		if err := s.repo.SetStatus(ctx, tx, p.ID, StatusReversed, nil, nil, &reason); err != nil {
			return err
		}
		if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, p.AllocationID, split.AllocationFailed, &reason); err != nil {
			return err
		}
		if err := s.splitRepo.RefreshExecutionStatus(ctx, tx, p.ExecutionID); err != nil {
			return err
		}
		if u, err := s.users.GetByID(ctx, tx, p.UserID); err == nil {
			_ = s.notifications.EnqueuePayoutResult(ctx, tx, u, p.AmountKobo, p.Reference, "reversed", reason)
		}
		return nil
	})
}

func (s *Service) failPayoutTx(ctx context.Context, tx pgx.Tx, p *Payout, reason string) error {
	if p.Status == StatusFailed {
		return nil
	}
	collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, p.UserID)
	if err != nil {
		return err
	}
	if _, err := s.wallets.ReversePayout(ctx, tx, collection.ID, p.AmountKobo,
		"payout_reversal:"+p.ID.String(), "Payout failed "+p.Reference); err != nil {
		return err
	}
	if err := s.repo.SetStatus(ctx, tx, p.ID, StatusFailed, nil, nil, &reason); err != nil {
		return err
	}
	if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, p.AllocationID, split.AllocationFailed, &reason); err != nil {
		return err
	}
	return s.splitRepo.RefreshExecutionStatus(ctx, tx, p.ExecutionID)
}

// ReconcilePayouts verifies processing payouts with the provider.
func (s *Service) ReconcilePayouts(ctx context.Context, limit int) (int, error) {
	if s.provider == nil {
		return 0, ErrProviderUnavailable
	}
	items, err := s.repo.ListProcessing(ctx, s.db.Pool, time.Now().Add(-2*time.Minute), limit)
	if err != nil {
		return 0, err
	}
	checked := 0
	for _, p := range items {
		t, err := s.provider.VerifyTransfer(ctx, p.Reference)
		if err != nil {
			s.log.Warn("payout reconciliation lookup failed", "payout_id", p.ID, "provider_error", providerErrorSummary(err))
			continue
		}
		checked++
		switch t.Status {
		case "success":
			if err := s.completePayout(ctx, p.ID, &t.TransferCode, &t.Reference); err != nil {
				return checked, err
			}
		case "failed":
			if err := s.failPayout(ctx, p.ID, "The transfer was rejected by the provider."); err != nil {
				return checked, err
			}
		case "reversed":
			if err := s.reverseSuccessfulPayout(ctx, p.ID, "provider reversal"); err != nil {
				return checked, err
			}
		}
	}
	return checked, nil
}

// Get returns a payout enforcing ownership.
func (s *Service) Get(ctx context.Context, userID, payoutID uuid.UUID) (*Payout, error) {
	p, err := s.repo.GetForUser(ctx, s.db.Pool, payoutID, userID)
	if errors.Is(err, database.ErrNotFound) {
		return nil, ErrPayoutNotFound
	}
	return p, err
}

// List returns a user's payouts.
func (s *Service) List(ctx context.Context, userID uuid.UUID, limit, offset int) ([]Payout, error) {
	return s.repo.ListForUser(ctx, s.db.Pool, userID, limit, offset)
}

func isBusinessSplitError(err error) bool {
	return errors.Is(err, split.ErrInsufficientFunds) || errors.Is(err, split.ErrInvalidRule) ||
		errors.Is(err, split.ErrInvalidAmount) || errors.Is(err, ledger.ErrInsufficientFunds)
}

// providerErrorSummary returns a log-safe error description. Raw provider
// errors can contain URLs, account numbers or other customer data.
func providerErrorSummary(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, paystack.ErrDisabled) {
		return "provider_disabled"
	}
	var apiErr *paystack.APIError
	if errors.As(err, &apiErr) {
		return fmt.Sprintf("paystack_status_%d", apiErr.StatusCode)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "provider_timeout"
	}
	return "provider_error"
}
