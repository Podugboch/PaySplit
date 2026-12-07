package split

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Podugboch/PaySplit/internal/beneficiary"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RuleService implements split-rule management.
type RuleService struct {
	db            *database.DB
	rules         *RuleRepository
	beneficiaries *beneficiary.Repository
}

// NewRuleService wires rule management.
func NewRuleService(db *database.DB, rules *RuleRepository, beneficiaries *beneficiary.Repository) *RuleService {
	return &RuleService{db: db, rules: rules, beneficiaries: beneficiaries}
}

// RuleInput is a create/update payload. Nil fields are unchanged on update.
type RuleInput struct {
	Name          *string
	Type          *string
	AmountKobo    *int64
	PercentageBps *int
	BeneficiaryID *uuid.UUID
	Priority      *int
	IsActive      *bool
	// ClearBeneficiary is needed to distinguish "not provided" from "remove"
	// when a rule changes to savings.
	ClearBeneficiary bool
}

func validType(t string) bool {
	return t == string(KindFixed) || t == string(KindPercentage) || t == string(KindSavings)
}

func validateRule(r *Rule) error {
	if strings.TrimSpace(r.Name) == "" || len(r.Name) > 100 {
		return fmt.Errorf("%w: name is required (max 100 characters)", ErrInvalidRuleInput)
	}
	if !validType(r.Type) {
		return fmt.Errorf("%w: type must be fixed, percentage or savings", ErrInvalidRuleInput)
	}
	if r.Priority < 0 || r.Priority > 10000 {
		return fmt.Errorf("%w: priority must be between 0 and 10000", ErrInvalidRuleInput)
	}
	switch RuleKind(r.Type) {
	case KindFixed:
		if r.AmountKobo == nil || *r.AmountKobo <= 0 || r.PercentageBps != nil {
			return fmt.Errorf("%w: fixed rules need a positive amount and no percentage", ErrInvalidRuleInput)
		}
		if r.BeneficiaryID == nil {
			return fmt.Errorf("%w: fixed rules need a beneficiary", ErrInvalidRuleInput)
		}
	case KindPercentage:
		if r.PercentageBps == nil || *r.PercentageBps <= 0 || *r.PercentageBps > 10000 || r.AmountKobo != nil {
			return fmt.Errorf("%w: percentage rules need 1..10000 bps and no amount", ErrInvalidRuleInput)
		}
		if r.BeneficiaryID == nil {
			return fmt.Errorf("%w: percentage rules need a beneficiary", ErrInvalidRuleInput)
		}
	case KindSavings:
		hasAmount := r.AmountKobo != nil && *r.AmountKobo > 0
		hasPct := r.PercentageBps != nil && *r.PercentageBps > 0
		if hasAmount == hasPct {
			return fmt.Errorf("%w: savings rules need exactly one of amount or percentage", ErrInvalidRuleInput)
		}
		if !hasAmount && *r.PercentageBps > 10000 {
			return fmt.Errorf("%w: savings percentage must be at most 10000 bps", ErrInvalidRuleInput)
		}
		if r.BeneficiaryID != nil {
			return fmt.Errorf("%w: savings rules cannot target a beneficiary", ErrInvalidRuleInput)
		}
	}
	return nil
}

func (s *RuleService) validateBeneficiary(ctx context.Context, q database.Querier, userID uuid.UUID, r *Rule) error {
	if r.BeneficiaryID == nil {
		return nil
	}
	if _, err := s.beneficiaries.GetForUser(ctx, q, *r.BeneficiaryID, userID); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return ErrBeneficiaryNotFound
		}
		return err
	}
	return nil
}

// Create adds a rule, serializing rule changes per user so the 100% check
// cannot race.
func (s *RuleService) Create(ctx context.Context, userID uuid.UUID, in RuleInput) (*Rule, error) {
	r := &Rule{UserID: userID, Priority: 100, IsActive: true, Type: string(KindFixed)}
	applyRuleInput(r, in)
	if err := validateRule(r); err != nil {
		return nil, err
	}
	var out *Rule
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		if err := s.validateBeneficiary(ctx, tx, userID, r); err != nil {
			return err
		}
		if r.IsActive && r.PercentageBps != nil {
			total, err := s.rules.SumActivePercentBps(ctx, tx, userID, nil)
			if err != nil {
				return err
			}
			if total+*r.PercentageBps > 10000 {
				return ErrConflictingAllocations
			}
		}
		if err := s.rules.Create(ctx, tx, r); err != nil {
			return err
		}
		out = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Update changes a rule.
func (s *RuleService) Update(ctx context.Context, userID, id uuid.UUID, in RuleInput) (*Rule, error) {
	var out *Rule
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		r, err := s.rules.GetForUser(ctx, tx, id, userID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return ErrRuleNotFound
			}
			return err
		}
		applyRuleInput(r, in)
		if err := validateRule(r); err != nil {
			return err
		}
		if err := s.validateBeneficiary(ctx, tx, userID, r); err != nil {
			return err
		}
		if r.IsActive && r.PercentageBps != nil {
			total, err := s.rules.SumActivePercentBps(ctx, tx, userID, &r.ID)
			if err != nil {
				return err
			}
			if total+*r.PercentageBps > 10000 {
				return ErrConflictingAllocations
			}
		}
		out, err = s.rules.Update(ctx, tx, r)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetActive activates or deactivates a rule.
func (s *RuleService) SetActive(ctx context.Context, userID, id uuid.UUID, active bool) (*Rule, error) {
	var out *Rule
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		r, err := s.rules.GetForUser(ctx, tx, id, userID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return ErrRuleNotFound
			}
			return err
		}
		if active && r.PercentageBps != nil {
			total, err := s.rules.SumActivePercentBps(ctx, tx, userID, &r.ID)
			if err != nil {
				return err
			}
			if total+*r.PercentageBps > 10000 {
				return ErrConflictingAllocations
			}
		}
		out, err = s.rules.SetActive(ctx, tx, id, userID, active)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Delete removes a rule.
func (s *RuleService) Delete(ctx context.Context, userID, id uuid.UUID) error {
	err := s.rules.Delete(ctx, s.db.Pool, id, userID)
	if errors.Is(err, database.ErrNotFound) {
		return ErrRuleNotFound
	}
	return err
}

// List returns a user's rules.
func (s *RuleService) List(ctx context.Context, userID uuid.UUID, activeOnly bool) ([]Rule, error) {
	return s.rules.List(ctx, s.db.Pool, userID, activeOnly)
}

// Preview computes a split without moving money.
func (s *RuleService) Preview(ctx context.Context, userID uuid.UUID, amount int64) (*EngineResult, error) {
	rules, err := s.rules.ActiveEngineRules(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, err
	}
	return Calculate(amount, rules)
}

func applyRuleInput(r *Rule, in RuleInput) {
	if in.Name != nil {
		r.Name = strings.TrimSpace(*in.Name)
	}
	if in.Type != nil {
		r.Type = *in.Type
		// Changing type clears fields that are invalid for the new type; any
		// explicitly supplied field is applied afterwards.
		switch RuleKind(*in.Type) {
		case KindFixed:
			r.PercentageBps = nil
			r.BeneficiaryID = nil
		case KindPercentage:
			r.AmountKobo = nil
			r.BeneficiaryID = nil
		case KindSavings:
			r.BeneficiaryID = nil
		}
	}
	if in.AmountKobo != nil {
		r.AmountKobo = in.AmountKobo
	}
	if in.PercentageBps != nil {
		r.PercentageBps = in.PercentageBps
	}
	if in.BeneficiaryID != nil {
		r.BeneficiaryID = in.BeneficiaryID
	}
	if in.ClearBeneficiary {
		r.BeneficiaryID = nil
	}
	if in.Priority != nil {
		r.Priority = *in.Priority
	}
	if in.IsActive != nil {
		r.IsActive = *in.IsActive
	}
}

func lockUser(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	var id uuid.UUID
	return database.MapError(tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&id))
}
