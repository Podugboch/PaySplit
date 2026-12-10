package split

import (
	"context"
	"fmt"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/wallet"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ExecutionService computes and records a split inside a caller-provided
// transaction. It moves savings allocations immediately and leaves payout
// allocations pending for the payout domain to fund and send.
type ExecutionService struct {
	db      *database.DB
	rules   *RuleRepository
	repo    *ExecutionRepository
	wallets *wallet.Service
}

// NewExecutionService wires the split execution service.
func NewExecutionService(db *database.DB, rules *RuleRepository, repo *ExecutionRepository, wallets *wallet.Service) *ExecutionService {
	return &ExecutionService{db: db, rules: rules, repo: repo, wallets: wallets}
}

// ExecuteInput describes one split run.
type ExecuteInput struct {
	UserID          uuid.UUID
	AmountKobo      int64
	Source          string // webhook, manual, scheduled
	SalaryDepositID *uuid.UUID
	Reference       string
}

// Execute calculates the split, records the execution, transfers savings and
// returns pending payout allocations for the caller to turn into payouts.
// PreviewInTx computes allocations inside the caller's transaction
// without mutating money (Phase 16 whole-distribution risk precheck).
func (s *ExecutionService) PreviewInTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, amountKobo int64) (*EngineResult, error) {
	engineRules, err := s.rules.ActiveEngineRules(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	return Calculate(amountKobo, engineRules)
}

func (s *ExecutionService) Execute(ctx context.Context, tx pgx.Tx, in ExecuteInput) (*Execution, []Allocation, error) {
	if in.AmountKobo <= 0 {
		return nil, nil, ErrInvalidAmount
	}
	engineRules, err := s.rules.ActiveEngineRules(ctx, tx, in.UserID)
	if err != nil {
		return nil, nil, err
	}
	result, err := Calculate(in.AmountKobo, engineRules)
	if err != nil {
		return nil, nil, err
	}

	collection, err := s.wallets.GetByType(ctx, tx, in.UserID, wallet.TypeCollection)
	if err != nil {
		return nil, nil, err
	}
	var savings *wallet.Wallet
	if hasSavings(result.Allocations) {
		savings, err = s.wallets.GetByType(ctx, tx, in.UserID, wallet.TypeSavings)
		if err != nil {
			return nil, nil, err
		}
	}

	e := &Execution{
		UserID: in.UserID, SalaryDepositID: in.SalaryDepositID, Reference: in.Reference,
		Source: in.Source, IncomingAmountKobo: result.IncomingKobo,
		TotalAllocatedKobo: result.TotalAllocatedKobo, RemainderKobo: result.RemainderKobo,
		Status: ExecutionProcessing,
	}
	if err := s.repo.Create(ctx, tx, e); err != nil {
		return nil, nil, err
	}

	allocs := make([]Allocation, 0, len(result.Allocations))
	for _, a := range result.Allocations {
		ruleID := a.RuleID
		alloc := Allocation{
			ExecutionID: e.ID, RuleID: &ruleID, BeneficiaryID: a.BeneficiaryID,
			Kind: a.Kind, AmountKobo: a.AmountKobo,
		}
		switch a.Kind {
		case AllocationSavings:
			savingsID := savings.ID
			alloc.DestinationWalletID = &savingsID
			ref := fmt.Sprintf("%s:savings:%s", in.Reference, a.RuleID)
			if _, err := s.wallets.Transfer(ctx, tx, collection.ID, savings.ID, a.AmountKobo,
				ref, "Savings allocation from split "+in.Reference); err != nil {
				return nil, nil, err
			}
			alloc.Status = AllocationSucceeded
		case AllocationPayout:
			alloc.Status = AllocationPending
		default:
			return nil, nil, fmt.Errorf("%w: unknown allocation kind %q", ErrInvalidRule, a.Kind)
		}
		if err := s.repo.CreateAllocation(ctx, tx, &alloc); err != nil {
			return nil, nil, err
		}
		allocs = append(allocs, alloc)
	}
	if err := s.repo.RefreshExecutionStatus(ctx, tx, e.ID); err != nil {
		return nil, nil, err
	}
	if loaded, err := s.repo.GetForUser(ctx, tx, e.ID, in.UserID); err == nil {
		e = loaded
	}
	return e, allocs, nil
}

func hasSavings(allocs []EngineAllocation) bool {
	for _, a := range allocs {
		if a.Kind == AllocationSavings {
			return true
		}
	}
	return false
}

// Get returns an execution with allocations.
func (s *ExecutionService) Get(ctx context.Context, userID, id uuid.UUID) (*Execution, error) {
	e, err := s.repo.GetForUser(ctx, s.db.Pool, id, userID)
	if err == database.ErrNotFound {
		return nil, ErrExecutionNotFound
	}
	return e, err
}

// List returns recent executions.
func (s *ExecutionService) List(ctx context.Context, userID uuid.UUID, limit, offset int) ([]Execution, error) {
	return s.repo.ListForUser(ctx, s.db.Pool, userID, limit, offset)
}
