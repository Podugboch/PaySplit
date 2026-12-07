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
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payment/routing"
	"github.com/Podugboch/PaySplit/internal/salaryid"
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
	Provider      gateway.TransferService
	Deposits      gateway.TransactionService
	Queue         Enqueuer
	Limits        kyc.Limits
	Log           *slog.Logger

	// Phase 6 routing (optional). When Router is nil or disabled, the
	// legacy single-provider path is used unchanged. Providers maps a
	// provider name to its transfer service for owned-attempt
	// reconciliation and failover attempts. RouteDescriptors supplies
	// in-memory/config provider facts; database-backed funding/status are
	// merged transactionally by the payout service.
	Providers map[string]gateway.TransferService
	// DepositProviders maps a provider name to its transaction service for
	// deposit reconciliation discovery (Paystack time-window listing;
	// Monnify per-reserved-account listing). Optional: falls back to
	// Deposits as the Paystack service when unset.
	DepositProviders map[string]gateway.TransactionService
	Router           *routing.Engine
	RoutingRepo      *routing.Repository
	RouteDescriptors func(ctx context.Context) ([]routing.Descriptor, error)
	DefaultProvider  string
	// SalaryID is the optional Phase 10C.2 provenance/classification
	// service. When set, deposit recording atomically writes the
	// unconfirmed provenance credit + evidence snapshot and enqueues
	// bounded classification. When nil, recording behaves as before
	// (no provenance side effects).
	SalaryID *salaryid.Service
	// AutoDistributionSuspended is the global automatic-distribution
	// kill-switch (Phase 10C.5): crediting and manual execution continue,
	// automatic + scheduled distributions hold.
	AutoDistributionSuspended bool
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
	provider      gateway.TransferService
	deposits      gateway.TransactionService
	queue         Enqueuer
	limits        kyc.Limits
	log           *slog.Logger

	providers        map[string]gateway.TransferService
	depositProviders map[string]gateway.TransactionService
	router           *routing.Engine
	routingRepo      *routing.Repository
	routeDescriptors func(ctx context.Context) ([]routing.Descriptor, error)
	defaultProvider  string
	salaryID         *salaryid.Service
	autoSuspended    bool
}

// NewService builds the payout service.
func NewService(d Deps) *Service {
	def := d.DefaultProvider
	if def == "" {
		def = "paystack"
	}
	return &Service{
		db: d.DB, repo: d.Repo, users: d.Users, beneficiaries: d.Beneficiaries,
		wallets: d.Wallets, ledger: d.Ledger, splitExec: d.SplitExec, splitRepo: d.SplitRepo,
		notifications: d.Notifications, provider: d.Provider, deposits: d.Deposits, queue: d.Queue, limits: d.Limits, log: d.Log,
		providers: d.Providers, depositProviders: d.DepositProviders, router: d.Router, routingRepo: d.RoutingRepo,
		routeDescriptors: d.RouteDescriptors, defaultProvider: def, salaryID: d.SalaryID,
		autoSuspended: d.AutoDistributionSuspended,
	}
}

// requireOwnershipTier enforces the ownership-evidence policy: tier >= 2
// (face match with passed liveness) is required to create or retry payouts.
// Demographic-only tier 1 confers no payout privileges.
func (s *Service) requireOwnershipTier(ctx context.Context, q database.Querier, userID uuid.UUID) error {
	u, err := s.users.GetByID(ctx, q, userID)
	if err != nil {
		return err
	}
	if u.KYCTier < 2 {
		return ErrOwnershipEvidenceRequired
	}
	return nil
}

// RecordDeposit stores an incoming salary deposit and enqueues processing. It
// is idempotent per provider reference.
func (s *Service) RecordDeposit(ctx context.Context, userID uuid.UUID, amount int64, providerRef string, paidAt *time.Time, raw json.RawMessage, ev salaryid.EvidenceSnapshot) (bool, error) {
	return s.RecordDepositFrom(ctx, "paystack", userID, amount, providerRef, paidAt, raw, ev)
}

// RecordDepositFrom stores a deposit owned by the given provider. Provider
// ownership is persisted so references are never resolved across providers.
//
// Phase 10C.2 (atomic provenance crediting): when the salary-identification
// service is wired, the SAME transaction also (a) writes the unconfirmed
// provenance credit, (b) stores the provider-reported evidence snapshot
// (fingerprinted; raw sender account numbers are never persisted), and
// (c) enqueues the bounded classification job (run_at in the past so the
// queue's run_at ordering classifies before legacy distribution picks the
// deposit up — classification itself never distributes in this phase).
// A duplicate deposit (created=false) writes no provenance twice.
func (s *Service) RecordDepositFrom(ctx context.Context, provider string, userID uuid.UUID, amount int64, providerRef string, paidAt *time.Time, raw json.RawMessage, ev salaryid.EvidenceSnapshot) (bool, error) {
	created := false
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		d := &SalaryDeposit{UserID: userID, AmountKobo: amount, Provider: provider, ProviderReference: providerRef, PaidAt: paidAt}
		var err error
		created, err = s.repo.CreateDeposit(ctx, tx, d, raw)
		if err != nil || !created {
			return err
		}
		if ev.Provider == "" {
			ev.Provider = provider
		}
		if s.salaryID != nil {
			if _, _, err := s.salaryID.RecordUnconfirmedCredit(ctx, tx, userID, d.ID, amount, "credit:"+provider+":"+providerRef); err != nil {
				return err
			}
			if ev.SenderName != "" || ev.SenderBank != "" || ev.SenderAccountNumber != "" || ev.Narration != "" {
				if err := s.salaryID.RecordEvidenceSnapshot(ctx, tx, userID, d.ID, ev, "system:webhook"); err != nil {
					return err
				}
			}
			if s.queue != nil {
				if err := s.queue.Enqueue(ctx, tx, salaryid.JobClassifySalaryDeposit,
					map[string]any{"deposit_id": d.ID}, time.Now().Add(-time.Second)); err != nil {
					return err
				}
			}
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
	return s.db.RetryTx(ctx, pgx.TxOptions{}, 3, func(tx pgx.Tx) error {
		d, err := s.repo.GetDepositForUpdate(ctx, tx, depositID)
		if err != nil {
			return err
		}
		execExists, err := s.repo.ExecutionExistsForDeposit(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		alreadyCredited := d.Status == "processed" || d.Status == "failed"
		if alreadyCredited && execExists {
			return nil // distributed (or business-error settled) exactly once
		}
		u, err := s.users.GetByID(ctx, tx, d.UserID)
		if err != nil {
			return err
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, d.UserID)
		if err != nil {
			return err
		}
		distributable := d.AmountKobo
		if !alreadyCredited {
			// A verified reversal that landed before this job ran must
			// never be re-credited (decision 6): fail closed.
			if s.salaryID != nil && d.ClassificationStatus == salaryid.ClassHeldReversed {
				s.log.Warn("deposit processing skipped: held_reversed", "deposit_id", d.ID)
				return s.repo.SetDepositStatus(ctx, tx, d.ID, "processed")
			}
			if _, err := s.wallets.CreditDeposit(ctx, tx, collection.ID, d.AmountKobo,
				"deposit:"+d.ID.String(), "Salary deposit "+d.ProviderReference); err != nil {
				return err
			}
			if err := s.repo.SetDepositStatus(ctx, tx, d.ID, "processing"); err != nil {
				return err
			}
			// Phase 10C.3 gate: crediting is unconditional accounting;
			// automatic distribution requires salary eligibility.
			// Pending/uncertain deposits fail closed: credited, held,
			// notified — a later classification/confirmation re-drives
			// this job into the distribution phase below.
			// Re-read available balance post-credit: the in-memory wallet
			// struct predates CreditDeposit's projection update.
			freshAvail := collection.AvailableBalance
			if s.salaryID != nil {
				if err := tx.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE id = $1`, collection.ID).Scan(&freshAvail); err != nil {
					return err
				}
			}
			if s.effectiveAutoSuspended(ctx, tx) || (s.salaryID != nil && (d.ClassificationStatus != salaryid.ClassSalaryEligible || s.distributionSuspended(ctx, tx, d.UserID) || s.activationBlocked(ctx, tx, d.UserID, freshAvail))) {
				s.log.Warn("deposit held pending salary confirmation",
					"user_id", d.UserID, "deposit_id", d.ID, "classification", d.ClassificationStatus)
				if nerr := s.notifications.EnqueuePayoutResultDeduped(ctx, tx, u, d.AmountKobo,
					"deposit "+d.ProviderReference, "held",
					"Funds received in your collection wallet and held pending salary confirmation. Confirm this deposit as salary to distribute it.",
					"held:"+d.ID.String()); nerr != nil {
					s.log.Error("enqueue held-deposit notification", "error", nerr)
				}
				return s.repo.SetDepositStatus(ctx, tx, d.ID, "processed")
			}
		} else {
			// Re-drive after classification/confirmation: credit already
			// posted exactly once; distribute only the unconsumed remainder.
			// A reversal deficit suspends automatic distribution (decision 6).
			if s.effectiveAutoSuspended(ctx, tx) || (s.salaryID != nil && (d.ClassificationStatus != salaryid.ClassSalaryEligible || s.distributionSuspended(ctx, tx, d.UserID) || s.activationBlocked(ctx, tx, d.UserID, collection.AvailableBalance))) {
				return nil
			}
			if s.salaryID != nil {
				consumed, err := s.salaryID.DepositConsumedTotal(ctx, tx, d.ID)
				if err != nil {
					return err
				}
				distributable = d.AmountKobo - consumed
				if distributable <= 0 {
					return nil
				}
				if collection.AvailableBalance < distributable {
					s.log.Error("confirmed deposit cannot re-drive: wallet balance short",
						"deposit_id", d.ID, "distributable", distributable, "available", collection.AvailableBalance)
					return nil // fail closed; no partial distribution
				}
			}
		}

		exec, allocs, err := s.splitExec.Execute(ctx, tx, split.ExecuteInput{
			UserID: d.UserID, AmountKobo: distributable, Source: "webhook",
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
		// Phase 10C.3: atomically consume exactly the provenance this
		// distribution moved (savings legs + reserved payout legs) from
		// the identified bucket for THIS deposit. Remainder stays
		// identified-unconsumed. Any failure rolls back credit+split.
		if s.salaryID != nil {
			moved, err := s.movedAmountForExecution(ctx, tx, exec.ID, allocs)
			if err != nil {
				return err
			}
			if moved > 0 {
				if _, err := s.salaryID.Consume(ctx, tx, salaryid.ConsumeInput{
					UserID: d.UserID, ExecutionID: &exec.ID, AmountKobo: moved,
					Bucket: salaryid.BucketIdentified, DepositID: &d.ID,
					Reference: "consume:exec:" + exec.ID.String(),
				}); err != nil {
					return err
				}
			}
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

// movedAmountForExecution sums what a split actually moved out of the
// collection wallet: succeeded savings legs + payout amounts reserved
// by createPayouts for this execution.
func (s *Service) movedAmountForExecution(ctx context.Context, tx pgx.Tx, executionID uuid.UUID, allocs []split.Allocation) (int64, error) {
	var moved int64
	for _, a := range allocs {
		if a.Kind == split.AllocationSavings && a.Status == split.AllocationSucceeded {
			moved += a.AmountKobo
		}
	}
	payoutSum, err := s.repo.SumPayoutsForExecution(ctx, tx, executionID)
	if err != nil {
		return 0, err
	}
	return moved + payoutSum, nil
}

// effectiveAutoSuspended reports whether automatic distribution is
// suspended by config OR by the durable DB control row (Phase 10D.1).
// Any DB read error fails CLOSED (suspended) — coordination failures
// must never authorize unsafe submissions.
func (s *Service) effectiveAutoSuspended(ctx context.Context, q database.Querier) bool {
	if s.autoSuspended {
		return true
	}
	if s.salaryID == nil {
		return false
	}
	v, err := s.salaryID.AutoDistributionSuspended(ctx, q)
	if err != nil {
		s.log.Error("suspension control read failed; failing closed", "error", err)
		return true
	}
	return v
}

// ErrScheduleInsufficientIdentified is returned by ExecuteScheduled when
// identified provenance cannot satisfy the scheduled amount and partial
// execution was not explicitly preferred. The schedule is skipped
// (fail closed) — unconfirmed funds are never supplemented.
var ErrScheduleInsufficientIdentified = errors.New("payout: insufficient identified salary funds for schedule")

// ErrAutoDistributionSuspended is returned when the global suspension
// flag blocks an automatic/scheduled distribution (Phase 10C.5).
var ErrAutoDistributionSuspended = errors.New("payout: automatic distribution suspended")

// ErrProvenanceDriftSuspended is returned when activation reconciliation
// drift suspends a scheduled distribution (Phase 10C.5).
var ErrProvenanceDriftSuspended = errors.New("payout: provenance drift suspends distribution")

// ExecuteManual runs a split against the collection wallet's existing balance.
// sel optionally scopes provenance consumption to one deposit or payroll
// profile (Phase 10C.4); the zero selection is general execution.
func (s *Service) ExecuteManual(ctx context.Context, userID uuid.UUID, amount int64, sel salaryid.ManualSelection) (*split.Execution, error) {
	return s.execute(ctx, userID, amount, "manual", false, nil, sel)
}

// ExecuteScheduled runs a split triggered by a pay-cycle schedule.
// amount == 0 means "all spendable identified funds". allowPartial and
// payrollSourceID come from the schedule row (Phase 10C.3, decision 1).
func (s *Service) ExecuteScheduled(ctx context.Context, userID uuid.UUID, amount int64, allowPartial bool, payrollSourceID *uuid.UUID) (*split.Execution, error) {
	return s.execute(ctx, userID, amount, "scheduled", allowPartial, payrollSourceID, salaryid.ManualSelection{})
}

func (s *Service) execute(ctx context.Context, userID uuid.UUID, amount int64, source string, allowPartial bool, payrollSourceID *uuid.UUID, sel salaryid.ManualSelection) (*split.Execution, error) {
	var exec *split.Execution
	// RetryTx: distribution txs lock counter+wallet+deposits in orders
	// that can contend with the deposit path; bounded retry on
	// serialization/deadlock is the documented backstop (design §5.6).
	err := s.db.RetryTx(ctx, pgx.TxOptions{}, 3, func(tx pgx.Tx) error {
		u, err := s.users.GetByID(ctx, tx, userID)
		if err != nil {
			return err
		}
		var bal *salaryid.Balances
		if s.salaryID != nil {
			bal, err = s.salaryID.LockBalances(ctx, tx, userID)
			if err != nil {
				return err
			}
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, userID)
		if err != nil {
			return err
		}
		if source == "scheduled" && s.effectiveAutoSuspended(ctx, tx) {
			return ErrAutoDistributionSuspended
		}
		if source == "scheduled" && s.salaryID != nil {
			availIdentified, err := s.salaryID.AvailableForBucket(ctx, tx, userID, salaryid.BucketIdentified, payrollSourceID)
			if err != nil {
				return err
			}
			spendable := availIdentified - bal.Deficit
			if spendable < 0 {
				spendable = 0
			}
			if s.activationBlocked(ctx, tx, userID, collection.AvailableBalance) {
				return ErrProvenanceDriftSuspended
			}
			if amount == 0 {
				amount = spendable
			}
			if spendable < amount {
				if allowPartial && spendable > 0 {
					amount = spendable
				} else {
					return ErrScheduleInsufficientIdentified
				}
			}
		}
		if amount <= 0 {
			return wallet.ErrInsufficientWalletBalance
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
		// Phase 10C.3 provenance consumption, atomic with the split:
		// scheduled spends identified only (profile-scoped when set);
		// manual spends unconfirmed first, then identified (general
		// wallet execution; explicit selections are a 10C.4 API).
		if s.salaryID != nil {
			moved, err := s.movedAmountForExecution(ctx, tx, e.ID, allocs)
			if err != nil {
				return err
			}
			if moved > 0 {
				if source == "scheduled" {
					if _, err := s.salaryID.Consume(ctx, tx, salaryid.ConsumeInput{
						UserID: userID, ExecutionID: &e.ID, AmountKobo: moved,
						Bucket: salaryid.BucketIdentified, PayrollSourceID: payrollSourceID,
						Reference: "consume:exec:" + e.ID.String(),
					}); err != nil {
						return err
					}
				} else if sel.DepositID != nil {
					// Explicit deposit selection: consume only that deposit's
					// provenance in its current bucket (decision 2).
					var owner uuid.UUID
					var cls string
					if err := tx.QueryRow(ctx, `SELECT user_id, classification_status FROM salary_deposits WHERE id = $1`, *sel.DepositID).Scan(&owner, &cls); err != nil {
						return salaryid.ErrOwnership
					}
					if owner != userID {
						return salaryid.ErrOwnership
					}
					bucket := salaryid.BucketUnconfirmed
					if cls == salaryid.ClassSalaryEligible {
						bucket = salaryid.BucketIdentified
					}
					if _, err := s.salaryID.Consume(ctx, tx, salaryid.ConsumeInput{
						UserID: userID, ExecutionID: &e.ID, AmountKobo: moved,
						Bucket: bucket, DepositID: sel.DepositID,
						Reference: "consume:exec:" + e.ID.String(),
					}); err != nil {
						return err
					}
				} else if sel.PayrollSourceID != nil {
					// Explicit profile selection: identified funds of that
					// payroll source only (isolation, decision 4).
					if _, err := s.salaryID.GetPayrollSource(ctx, tx, userID, *sel.PayrollSourceID); err != nil {
						return err
					}
					if _, err := s.salaryID.Consume(ctx, tx, salaryid.ConsumeInput{
						UserID: userID, ExecutionID: &e.ID, AmountKobo: moved,
						Bucket: salaryid.BucketIdentified, PayrollSourceID: sel.PayrollSourceID,
						Reference: "consume:exec:" + e.ID.String(),
					}); err != nil {
						return err
					}
				} else {
					unconfPortion := moved
					if bal.UnconfirmedUnconsumed < unconfPortion {
						unconfPortion = bal.UnconfirmedUnconsumed
					}
					if unconfPortion > 0 {
						if _, err := s.salaryID.Consume(ctx, tx, salaryid.ConsumeInput{
							UserID: userID, ExecutionID: &e.ID, AmountKobo: unconfPortion,
							Bucket:    salaryid.BucketUnconfirmed,
							Reference: "consume:exec:" + e.ID.String() + ":unconf",
						}); err != nil {
							return err
						}
					}
					if rest := moved - unconfPortion; rest > 0 {
						if _, err := s.salaryID.Consume(ctx, tx, salaryid.ConsumeInput{
							UserID: userID, ExecutionID: &e.ID, AmountKobo: rest,
							Bucket:    salaryid.BucketIdentified,
							Reference: "consume:exec:" + e.ID.String() + ":ident",
						}); err != nil {
							return err
						}
					}
				}
			}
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
	if u.KYCTier < 2 {
		// Ownership gate: demographic-only verification (tier 1) or none
		// (tier 0) cannot create payouts, whatever the configured limits.
		// Allocations are marked failed; funds stay in the collection
		// wallet (savings allocations already applied remain valid).
		for i := range allocs {
			a := &allocs[i]
			if a.Kind != split.AllocationPayout || a.Status != split.AllocationPending {
				continue
			}
			if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, a.ID, split.AllocationFailed, func() *string {
				r := "Ownership verification (face match with liveness) is required before payouts."
				return &r
			}()); err != nil {
				return err
			}
		}
		return nil
	}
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
// under a lock and the intent is persisted as "submitted" BEFORE the network
// call, so a crash or timeout can never cause a blind resubmission. A network
// failure leaves the intent in "unknown" with funds still reserved until the
// provider gives an authoritative answer.
func (s *Service) ProcessPayout(ctx context.Context, payoutID uuid.UUID) error {
	return s.processPayout(ctx, payoutID, false)
}

// ProcessPayoutExplicitRetry is ProcessPayout for an explicit, user-initiated
// retry (RetryPayout re-reserved the funds under a fresh user action). It is
// NOT automatic failover: in the routed path it may make one fresh provider
// selection after a terminal failure, but it never submits to a second
// provider in the same invocation, and contradictory evidence still blocks
// any submission. Automatic/resumed processing must use ProcessPayout.
func (s *Service) ProcessPayoutExplicitRetry(ctx context.Context, payoutID uuid.UUID) error {
	return s.processPayout(ctx, payoutID, true)
}

func (s *Service) processPayout(ctx context.Context, payoutID uuid.UUID, explicitRetry bool) error {
	if s.provider == nil && len(s.providers) == 0 {
		return ErrProviderUnavailable
	}
	if s.routerEnabled() {
		return s.processPayoutRouted(ctx, payoutID, explicitRetry)
	}

	var intent *PaymentIntent
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		switch p.Status {
		case StatusPending:
			if err := s.repo.MarkProcessing(ctx, tx, payoutID); err != nil {
				return err
			}
		case StatusProcessing:
			// Resumed after a crash or timeout: reconcile, never resubmit.
		default:
			return nil // terminal
		}
		intent, err = s.repo.EnsureIntentForPayout(ctx, tx, p)
		return err
	})
	if err != nil || intent == nil {
		return err
	}
	if TerminalIntent(intent.State) {
		return s.syncFromTerminalIntent(ctx, intent)
	}

	var attempt *PaymentAttempt
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		locked, err := s.repo.GetIntentByPayoutForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		intent = locked
		if intent.State != IntentCreated {
			return nil // another actor already submitted; only verify
		}
		if err := s.requireOwnershipTier(ctx, tx, p.UserID); err != nil {
			return err
		}
		n, err := s.repo.NextAttemptNo(ctx, tx, intent.ID)
		if err != nil {
			return err
		}
		ref := p.Reference
		if n > 1 {
			ref = fmt.Sprintf("%s:r%d", p.Reference, n)
		}
		a, err := s.repo.CreateAttempt(ctx, tx, intent.ID, n, p.Provider, ref)
		if err != nil {
			return err
		}
		ok, err := s.repo.TransitionIntent(ctx, tx, intent.ID, IntentCreated, IntentSubmitted, &p.Provider, &ref, nil)
		if err != nil || !ok {
			return err
		}
		if err := s.repo.SetIntentAttempt(ctx, tx, intent.ID, a.ID); err != nil {
			return err
		}
		if err := s.repo.AppendIntentEvent(ctx, tx, intent.ID, &a.ID, IntentCreated, IntentSubmitted, "worker", "provider submission started"); err != nil {
			return err
		}
		attempt = a
		return nil
	})
	if err != nil {
		return err
	}
	if attempt == nil {
		return s.reconcileIntent(ctx, intent)
	}

	p, err := s.repo.GetByID(ctx, s.db.Pool, payoutID)
	if err != nil {
		return err
	}
	transfer, err := s.provider.InitiateTransfer(ctx, gateway.TransferRequest{
		RecipientCode: p.RecipientCode, AmountKobo: p.AmountKobo,
		Reason: "PaySplit transfer " + p.Reference, Reference: attempt.ProviderReference,
	})
	if err != nil && gateway.IsPreSubmission(err) {
		// Local circuit-breaker refusal: provably no submission occurred.
		// Return the attempt to created history and let the job retry;
		// funds stay reserved and nothing is marked unknown.
		kind := providerErrorSummary(err)
		if merr := s.markPreSubmissionRejected(ctx, attempt.ID, p.Provider, kind); merr != nil {
			return merr
		}
		return err
	}
	if err != nil && isAmbiguousProviderError(err) {
		// The request may have reached the provider before the connection
		// failed. Ask for the authoritative state before deciding anything.
		if t, verr := s.provider.VerifyTransfer(ctx, attempt.ProviderReference); verr == nil {
			transfer, err = t, nil
		} else {
			return s.markIntentUnknown(ctx, intent.ID, attempt.ID, providerErrorSummary(err))
		}
	}
	if err != nil {
		s.log.Error("transfer initiation failed", "payout_id", payoutID, "provider_error", providerErrorSummary(err))
		return s.failPayout(ctx, payoutID, "The transfer provider rejected the request.", "worker")
	}
	return s.applyTransferStatus(ctx, intent.ID, transfer, "worker")
}

func (s *Service) completePayout(ctx context.Context, payoutID uuid.UUID, transferCode, providerRef *string, actor string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if _, err := s.repo.EnsureIntentForPayout(ctx, tx, p); err != nil {
			return err
		}
		intent, err := s.repo.GetIntentByPayoutForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if p.Status == StatusSuccess && intent.State == IntentSucceeded {
			return nil
		}
		if p.Status == StatusFailed || p.Status == StatusReversed {
			// A late success after an authoritative terminal failure must never
			// re-credit automatically: the reservation was already released.
			// Record a critical discrepancy so the contradiction is visible
			// to administrators and blocks any further automatic submission
			// for this intent (see routeAndCreateAttempt).
			s.log.Error("provider reports success for an already-terminal payout; manual reconciliation required",
				"payout_id", p.ID, "status", p.Status, "intent_state", intent.State)
			ref := ""
			if intent.ProviderReference != nil {
				ref = *intent.ProviderReference
			}
			if _, err := s.repo.InsertDiscrepancy(ctx, tx, "late_event_after_failover", "payout", p.ID.String(), ref,
				"critical", "late provider success for terminal payout via "+actor+"; payout not settled from this evidence"); err != nil {
				s.log.Error("record late-success discrepancy failed", "error", err)
			}
			return s.repo.AppendIntentEvent(ctx, tx, intent.ID, intent.CurrentAttemptID, intent.State, intent.State,
				actor, "late provider success for terminal payout; manual review required")
		}
		if p.Status != StatusSuccess {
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
		}
		return s.transitionIntent(ctx, tx, intent, IntentSucceeded, actor, "provider confirmed success")
	})
}

// restoreProvenanceForPayout returns a terminally failed/reversed
// payout's provenance to the exact deposits/buckets it was consumed
// from (Phase 10C.3, decision 5). No-op when provenance is unwired.
func (s *Service) restoreProvenanceForPayout(ctx context.Context, tx pgx.Tx, payout *Payout) error {
	if s.salaryID == nil || payout.ExecutionID == uuid.Nil {
		return nil
	}
	_, err := s.salaryID.RestoreForExecution(ctx, tx, payout.ExecutionID, payout.AmountKobo,
		"restore:payout:"+payout.ID.String())
	return err
}

func (s *Service) failPayout(ctx context.Context, payoutID uuid.UUID, reason, actor string) error {
	return s.db.RetryTx(ctx, pgx.TxOptions{}, 3, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if _, err := s.repo.EnsureIntentForPayout(ctx, tx, p); err != nil {
			return err
		}
		intent, err := s.repo.GetIntentByPayoutForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if p.Status == StatusFailed {
			return s.transitionIntent(ctx, tx, intent, IntentFailed, actor, "duplicate failure confirmation")
		}
		if p.Status == StatusSuccess || p.Status == StatusReversed {
			s.log.Error("cannot fail an already-successful payout", "payout_id", p.ID)
			return s.repo.AppendIntentEvent(ctx, tx, intent.ID, intent.CurrentAttemptID, intent.State, intent.State,
				actor, "late provider failure for terminal payout; manual review required")
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if _, err := s.wallets.ReversePayout(ctx, tx, collection.ID, p.AmountKobo,
			"payout_reversal:"+p.ID.String(), "Payout failed "+p.Reference); err != nil {
			return err
		}
		if err := s.restoreProvenanceForPayout(ctx, tx, p); err != nil {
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
		return s.transitionIntent(ctx, tx, intent, IntentFailed, actor, reason)
	})
}

// reconsumeRestoredProvenance re-consumes, per deposit and bucket, the
// provenance previously restored for this payout (references minted by
// restoreProvenanceForPayout). No restore entries => legacy payout: no-op.
func (s *Service) reconsumeRestoredProvenance(ctx context.Context, tx pgx.Tx, p *Payout) error {
	prefix := "restore:payout:" + p.ID.String() + ":"
	rows, err := tx.Query(ctx, `SELECT salary_deposit_id, bucket, COALESCE(SUM(amount_kobo),0)
		FROM provenance_entries
		WHERE kind IN ('restore_identified','restore_unconfirmed')
		  AND substr(reference, 1, length($1)) = $1
		  AND salary_deposit_id IS NOT NULL
		GROUP BY salary_deposit_id, bucket`, prefix)
	if err != nil {
		return err
	}
	type portion struct {
		dep    uuid.UUID
		bucket string
		amt    int64
	}
	var portions []portion
	for rows.Next() {
		var po portion
		if err := rows.Scan(&po.dep, &po.bucket, &po.amt); err != nil {
			rows.Close()
			return err
		}
		if po.amt > 0 {
			portions = append(portions, po)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, po := range portions {
		depID := po.dep
		if _, err := s.salaryID.Consume(ctx, tx, salaryid.ConsumeInput{
			UserID: p.UserID, ExecutionID: &p.ExecutionID, AmountKobo: po.amt,
			Bucket: po.bucket, DepositID: &depID,
			Reference: "reconsume:payout:" + p.ID.String() + ":" + po.dep.String() + ":" + po.bucket,
		}); err != nil {
			return err
		}
	}
	return nil
}

// RetryPayout re-reserves funds for a failed payout and enqueues a new attempt.
func (s *Service) RetryPayout(ctx context.Context, userID, payoutID uuid.UUID) (*Payout, error) {
	var out *Payout
	err := s.db.RetryTx(ctx, pgx.TxOptions{}, 3, func(tx pgx.Tx) error {
		// Lock first, then check state: a concurrent retry may have already
		// re-reserved the funds between an unlocked read and this transaction.
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil || p.UserID != userID {
			return ErrPayoutNotFound
		}
		if p.Status != StatusFailed {
			// Also covers unresolved originals: submitted/processing/
			// unknown payouts are never failed, hence never retryable —
			// a retry here could duplicate an external payment whose
			// original outcome is still unresolved.
			return ErrPayoutNotRetryable
		}
		// Contradictory-evidence gate: an open critical discrepancy for
		// this payout (e.g. the provider later reported success for the
		// "failed" attempt) blocks retry BEFORE any funds are debited.
		var contradictory bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM financial_discrepancies
			WHERE kind = 'late_event_after_failover' AND entity_id = $1
			  AND status IN ('open', 'acknowledged'))`, p.ID.String()).Scan(&contradictory); err == nil && contradictory {
			return ErrContradictoryEvidence
		}
		if err := s.requireOwnershipTier(ctx, tx, userID); err != nil {
			return err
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
		// Phase 10C.3: re-consume the ORIGINAL restored provenance for
		// this payout (same deposits/buckets) — never silently draw on
		// other funds. Legacy payouts without restore entries skip.
		if s.salaryID != nil && p.ExecutionID != uuid.Nil {
			if err := s.reconsumeRestoredProvenance(ctx, tx, p); err != nil {
				return err
			}
		}
		if err := s.repo.SetStatus(ctx, tx, p.ID, StatusPending, nil, nil, nil); err != nil {
			return err
		}
		// Reopen the intent for a new attempt; attempt history is preserved.
		if err := s.repo.ResetIntentForRetry(ctx, tx, p.ID); err != nil {
			return err
		}
		if err := s.splitRepo.UpdateAllocationStatus(ctx, tx, p.AllocationID, split.AllocationProcessing, nil); err != nil {
			return err
		}
		if err := s.splitRepo.RefreshExecutionStatus(ctx, tx, p.ExecutionID); err != nil {
			return err
		}
		if s.queue != nil {
			// manual_retry marks this job as an explicit user retry (see
			// ProcessPayoutExplicitRetry); automatic/resumed jobs never
			// carry it.
			if err := s.queue.Enqueue(ctx, tx, JobProcessPayout, map[string]any{"payout_id": p.ID, "manual_retry": true}, time.Now()); err != nil {
				return err
			}
		}
		out = p
		return nil
	})
	return out, err
}

// HandleTransferEvent applies a signed Paystack transfer webhook. The
// reference may be the payout reference or any historical attempt reference.
func (s *Service) HandleTransferEvent(ctx context.Context, reference, status, reason string) error {
	return s.HandleTransferEventForProvider(ctx, "paystack", reference, status, reason)
}

// HandleTransferEventForProvider applies a transfer event only to attempts
// owned by the given provider. A reference from another provider is ignored.
// Events for superseded attempts (see Phase 6 failover) never settle a
// payout: a late success is recorded as a critical discrepancy for manual
// review instead of being applied to the current attempt.
func (s *Service) HandleTransferEventForProvider(ctx context.Context, provider, reference, status, reason string) error {
	// Authoritative ownership: the attempt row for (provider, reference).
	attempt, aerr := s.repo.GetAttemptByReference(ctx, s.db.Pool, provider, reference)
	var p *Payout
	var intent *PaymentIntent
	if aerr == nil && attempt != nil {
		intent, _ = s.repo.GetIntent(ctx, s.db.Pool, attempt.IntentID)
		if intent != nil && intent.PayoutID != nil {
			p, _ = s.repo.GetByID(ctx, s.db.Pool, *intent.PayoutID)
		}
	}
	if p == nil {
		var err error
		p, err = s.repo.GetByReference(ctx, s.db.Pool, reference)
		if err != nil {
			if !errors.Is(err, database.ErrNotFound) {
				return err
			}
			intent, ierr := s.repo.GetIntentByAttemptReference(ctx, s.db.Pool, provider, reference)
			if ierr != nil {
				if errors.Is(ierr, database.ErrNotFound) {
					return nil
				}
				return ierr
			}
			if intent.PayoutID == nil {
				return nil
			}
			p, err = s.repo.GetByID(ctx, s.db.Pool, *intent.PayoutID)
			if err != nil {
				return err
			}
		}
		// No attempt row matched: fall back to the intent/payout provider
		// projection, but never apply another provider's event.
		expected := p.Provider
		if intent != nil && intent.Provider != nil && *intent.Provider != "" {
			expected = *intent.Provider
		}
		if expected != provider {
			s.log.Warn("transfer event provider mismatch; ignoring", "payout_id", p.ID,
				"payout_provider", expected, "event_provider", provider)
			return nil
		}
	}
	// Superseded-attempt guard: a late event for an attempt that is no
	// longer current must not settle the payout or release/reserve funds,
	// whatever the intent's current state. It is recorded as a discrepancy.
	if attempt != nil && intent != nil && intent.CurrentAttemptID != nil &&
		*intent.CurrentAttemptID != attempt.ID {
		return s.recordSupersededAttemptEvent(ctx, p, intent, attempt, provider, status)
	}
	switch status {
	case "success":
		return s.completePayout(ctx, p.ID, nil, nil, "webhook")
	case "failed":
		// A terminal failure arriving by webhook for the CURRENT attempt
		// follows the Phase 5 path. (Automatic failover from a webhook
		// would need a fresh routing evaluation under the payout lock;
		// failing safely here releases the reservation exactly once and
		// the user/admin retry path can re-route a NEW attempt.)
		return s.failPayout(ctx, p.ID, "The transfer was rejected by the provider.", "webhook")
	case "reversed":
		return s.reverseSuccessfulPayout(ctx, p.ID, reason, "webhook")
	default:
		return nil
	}
}

// recordSupersededAttemptEvent handles late evidence for a non-current
// attempt. It never completes/fails the payout from that evidence.
func (s *Service) recordSupersededAttemptEvent(ctx context.Context, p *Payout, intent *PaymentIntent, attempt *PaymentAttempt, provider, status string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		locked, err := s.repo.GetIntentForUpdate(ctx, tx, intent.ID)
		if err != nil {
			return err
		}
		if locked.CurrentAttemptID != nil && *locked.CurrentAttemptID == attempt.ID {
			return nil // became current again (retry): let caller logic retry next delivery
		}
		detail := "late " + status + " webhook from " + provider + " for superseded attempt " + attempt.ID.String() + "; payout not settled from this evidence"
		if _, err := s.repo.InsertDiscrepancy(ctx, tx, "late_event_after_failover", "payout", p.ID.String(), attempt.ProviderReference,
			"critical", detail); err != nil {
			s.log.Error("record late-event discrepancy failed", "error", err)
		}
		return s.repo.AppendIntentEvent(ctx, tx, intent.ID, &attempt.ID, locked.State, locked.State, "webhook", detail)
	})
}

// reverseSuccessfulPayout handles a provider reversal of an already-settled
// transfer using reversal ledger entries, never destructive updates.
func (s *Service) reverseSuccessfulPayout(ctx context.Context, payoutID uuid.UUID, reason, actor string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if _, err := s.repo.EnsureIntentForPayout(ctx, tx, p); err != nil {
			return err
		}
		intent, err := s.repo.GetIntentByPayoutForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		if p.Status != StatusSuccess {
			if p.Status == StatusFailed || p.Status == StatusReversed {
				return s.transitionIntent(ctx, tx, intent, IntentReversed, actor, "provider reversal for unsettled payout")
			}
			if err := s.failPayoutTx(ctx, tx, p, reason); err != nil {
				return err
			}
			return s.transitionIntent(ctx, tx, intent, IntentFailed, actor, reason)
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
		if err := s.restoreProvenanceForPayout(ctx, tx, p); err != nil {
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
		return s.transitionIntent(ctx, tx, intent, IntentReversed, actor, reason)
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
	if err := s.restoreProvenanceForPayout(ctx, tx, p); err != nil {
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

// ReconcilePayouts verifies nonterminal intents with the provider. Unknown
// outcomes stay unknown (funds reserved) until the provider answers.
func (s *Service) ReconcilePayouts(ctx context.Context, limit int) (int, error) {
	if s.provider == nil {
		return 0, ErrProviderUnavailable
	}
	checked := 0
	intents, err := s.repo.ListUnresolvedIntents(ctx, s.db.Pool, time.Now().Add(-2*time.Minute), limit)
	if err != nil {
		return 0, err
	}
	for i := range intents {
		if err := s.reconcileIntent(ctx, &intents[i]); err != nil {
			return checked, err
		}
		checked++
	}

	// Adopt legacy processing payouts that predate the intent model. Adoption
	// only records orchestration metadata; nothing financial is rewritten.
	legacy, err := s.repo.ListProcessingWithoutIntent(ctx, s.db.Pool, time.Now().Add(-2*time.Minute), limit)
	if err != nil {
		return checked, err
	}
	for i := range legacy {
		p := &legacy[i]
		var intent *PaymentIntent
		err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var e error
			intent, e = s.repo.EnsureIntentForPayout(ctx, tx, p)
			if e != nil || intent.State != IntentCreated {
				return e
			}
			ref := p.Reference
			ok, e := s.repo.TransitionIntent(ctx, tx, intent.ID, IntentCreated, IntentSubmitted, &p.Provider, &ref, nil)
			if e != nil || !ok {
				return e
			}
			intent.State, intent.Provider, intent.ProviderReference = IntentSubmitted, &p.Provider, &ref
			return s.repo.AppendIntentEvent(ctx, tx, intent.ID, nil, IntentCreated, IntentSubmitted,
				"reconciliation", "adopted legacy processing payout")
		})
		if err != nil {
			return checked, err
		}
		if err := s.reconcileIntent(ctx, intent); err != nil {
			return checked, err
		}
		checked++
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
	if pe, ok := gateway.AsProviderError(err); ok {
		return string(pe.Kind)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return string(gateway.ErrTimeout)
	}
	return "provider_error"
}

// isAmbiguousProviderError reports whether the provider outcome is unknown.
// Transport errors, timeouts, cancellation, 5xx, 408 and 429 may all happen
// after the request reached the provider, so they must never be treated as a
// definitive failure. A 4xx response (other than 408/429) is authoritative.
func isAmbiguousProviderError(err error) bool {
	return gateway.IsAmbiguous(err)
}

// transitionIntent applies a guarded intent transition inside tx and records
// an immutable audit event. Terminal states are never rewound.
func (s *Service) transitionIntent(ctx context.Context, tx pgx.Tx, intent *PaymentIntent, to, actor, detail string) error {
	if intent.State == to {
		return nil
	}
	if TerminalIntent(intent.State) {
		return s.repo.AppendIntentEvent(ctx, tx, intent.ID, intent.CurrentAttemptID, intent.State, intent.State,
			actor, detail+"; ignored because intent is already terminal")
	}
	from := intent.State
	ok, err := s.repo.TransitionIntent(ctx, tx, intent.ID, from, to, nil, nil, nil)
	if err != nil || !ok {
		return err
	}
	if intent.CurrentAttemptID != nil {
		if err := s.repo.UpdateAttempt(ctx, tx, *intent.CurrentAttemptID, to, nil, nil); err != nil {
			return err
		}
		if s.routingRepo != nil {
			switch to {
			case IntentSucceeded:
				_ = s.routingRepo.SetReservationStatusByAttempt(ctx, tx, *intent.CurrentAttemptID, "consumed")
			case IntentFailed, IntentReversed:
				_ = s.routingRepo.SetReservationStatusByAttempt(ctx, tx, *intent.CurrentAttemptID, "released")
			}
		}
	}
	return s.repo.AppendIntentEvent(ctx, tx, intent.ID, intent.CurrentAttemptID, from, to, actor, detail)
}

// applyTransferStatus routes an authoritative provider transfer status.
func (s *Service) applyTransferStatus(ctx context.Context, intentID uuid.UUID, t *gateway.TransferResult, actor string) error {
	if t == nil {
		return nil
	}
	intent, err := s.repo.GetIntent(ctx, s.db.Pool, intentID)
	if err != nil {
		return err
	}
	if intent.PayoutID == nil {
		return ErrIntentNotFound
	}
	var code, ref *string
	if t.TransferCode != "" {
		code = &t.TransferCode
	}
	if t.Reference != "" {
		ref = &t.Reference
	}
	reason := t.Reason
	if t.FailureReason != "" {
		reason = t.FailureReason
	}
	switch t.Status {
	case gateway.TransferSuccess:
		return s.completePayout(ctx, *intent.PayoutID, code, ref, actor)
	case gateway.TransferFailed:
		return s.failPayout(ctx, *intent.PayoutID, "The transfer was rejected by the provider.", actor)
	case gateway.TransferReversed:
		return s.reverseSuccessfulPayout(ctx, *intent.PayoutID, reason, actor)
	default:
		return s.markIntentProcessing(ctx, intentID, t.RawStatus, code, ref, actor)
	}
}

// markIntentProcessing records a nonterminal provider status. Funds stay
// reserved and the reconciliation loop keeps polling.
func (s *Service) markIntentProcessing(ctx context.Context, intentID uuid.UUID, providerStatus string, code, ref *string, actor string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		intent, err := s.repo.GetIntentForUpdate(ctx, tx, intentID)
		if err != nil {
			return err
		}
		if TerminalIntent(intent.State) {
			return nil
		}
		if intent.PayoutID != nil {
			if err := s.repo.SetStatus(ctx, tx, *intent.PayoutID, StatusProcessing, code, ref, nil); err != nil {
				return err
			}
		}
		if intent.State == IntentProcessing {
			if intent.CurrentAttemptID != nil {
				ps := providerStatus
				return s.repo.UpdateAttempt(ctx, tx, *intent.CurrentAttemptID, IntentProcessing, &ps, nil)
			}
			return nil
		}
		from := intent.State
		ok, err := s.repo.TransitionIntent(ctx, tx, intent.ID, from, IntentProcessing, nil, nil, nil)
		if err != nil || !ok {
			return err
		}
		if intent.CurrentAttemptID != nil {
			ps := providerStatus
			if err := s.repo.UpdateAttempt(ctx, tx, *intent.CurrentAttemptID, IntentProcessing, &ps, nil); err != nil {
				return err
			}
		}
		return s.repo.AppendIntentEvent(ctx, tx, intent.ID, intent.CurrentAttemptID, from, IntentProcessing, actor,
			"provider status: "+providerStatus)
	})
}

// markIntentUnknown records an ambiguous provider outcome. The payout stays in
// processing and the reserved funds are NOT released; only an authoritative
// terminal failure may release them.
func (s *Service) markIntentUnknown(ctx context.Context, intentID, attemptID uuid.UUID, errClass string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		intent, err := s.repo.GetIntentForUpdate(ctx, tx, intentID)
		if err != nil {
			return err
		}
		if TerminalIntent(intent.State) {
			return nil
		}
		ok, err := s.repo.TransitionIntent(ctx, tx, intent.ID, intent.State, IntentUnknown, nil, nil, &errClass)
		if err != nil {
			return err
		}
		if err := s.repo.UpdateAttempt(ctx, tx, attemptID, IntentUnknown, nil, &errClass); err != nil {
			return err
		}
		if ok {
			return s.repo.AppendIntentEvent(ctx, tx, intent.ID, &attemptID, intent.State, IntentUnknown, "worker",
				"provider outcome unknown ("+errClass+"); funds remain reserved")
		}
		return nil
	})
}

// reconcileIntent verifies a nonterminal intent with the provider. A failed
// lookup changes nothing: only an authoritative answer moves the state.
func (s *Service) reconcileIntent(ctx context.Context, intent *PaymentIntent) error {
	if intent == nil {
		return nil
	}
	if TerminalIntent(intent.State) {
		return s.syncFromTerminalIntent(ctx, intent)
	}
	if intent.ProviderReference == nil {
		return nil
	}
	providerName := s.defaultProvider
	if intent.Provider != nil && *intent.Provider != "" {
		providerName = *intent.Provider
	}
	svc, ok := s.transferServiceFor(providerName)
	if !ok || svc == nil {
		// The owning provider has no wired service: the outcome stays
		// attached to that provider and funds stay reserved. Never verify
		// (or move) the attempt through another provider.
		s.log.Warn("intent reconciliation skipped: owning provider unavailable", "intent_id", intent.ID, "provider", providerName)
		return nil
	}
	t, err := svc.VerifyTransfer(ctx, *intent.ProviderReference)
	if err != nil {
		s.log.Warn("intent reconciliation lookup failed", "intent_id", intent.ID, "provider_error", providerErrorSummary(err))
		return nil
	}
	return s.applyTransferStatus(ctx, intent.ID, t, "reconciliation")
}

// syncFromTerminalIntent brings the payout projection in line with a terminal
// intent without ever rewinding a financial state.
func (s *Service) syncFromTerminalIntent(ctx context.Context, intent *PaymentIntent) error {
	if intent.PayoutID == nil {
		return nil
	}
	switch intent.State {
	case IntentSucceeded:
		return s.completePayout(ctx, *intent.PayoutID, nil, intent.ProviderReference, "reconciliation")
	case IntentFailed:
		return s.failPayout(ctx, *intent.PayoutID, "Provider confirmed the transfer failed.", "reconciliation")
	case IntentReversed:
		return s.reverseSuccessfulPayout(ctx, *intent.PayoutID, "provider reversal", "reconciliation")
	}
	return nil
}
