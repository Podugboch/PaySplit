// Package split implements the deterministic salary-splitting engine and the
// user-configurable split rules that feed it.
package split

import (
	"errors"
	"fmt"
	"sort"

	"github.com/Podugboch/PaySplit/internal/money"
	"github.com/google/uuid"
)

// RuleKind is the type of a split rule.
type RuleKind string

// Supported rule kinds.
const (
	KindFixed      RuleKind = "fixed"
	KindPercentage RuleKind = "percentage"
	KindSavings    RuleKind = "savings"
)

// AllocationKind is the destination class of an allocation.
const (
	AllocationPayout  = "payout"
	AllocationSavings = "savings"
)

// Engine errors.
var (
	ErrInvalidAmount     = errors.New("split: incoming amount must be positive")
	ErrInvalidRule       = errors.New("split: invalid rule")
	ErrInsufficientFunds = errors.New("split: insufficient funds to honour rule")
)

// EngineRule is the minimal rule representation consumed by the engine.
type EngineRule struct {
	ID            uuid.UUID
	Kind          RuleKind
	AmountKobo    int64
	PercentageBps int64
	BeneficiaryID *uuid.UUID
	Priority      int
}

// EngineAllocation is one computed destination amount.
type EngineAllocation struct {
	RuleID        uuid.UUID  `json:"rule_id"`
	Kind          string     `json:"kind"`
	BeneficiaryID *uuid.UUID `json:"beneficiary_id,omitempty"`
	AmountKobo    int64      `json:"amount_kobo"`
}

// EngineResult is the deterministic allocation of an incoming amount.
type EngineResult struct {
	IncomingKobo       int64              `json:"incoming_amount_kobo"`
	Allocations        []EngineAllocation `json:"allocations"`
	TotalAllocatedKobo int64              `json:"total_allocated_kobo"`
	RemainderKobo      int64              `json:"remainder_kobo"`
}

// InsufficientFundsError explains which rule could not be honoured.
type InsufficientFundsError struct {
	RuleID    uuid.UUID
	Requested int64
	Remaining int64
}

func (e *InsufficientFundsError) Error() string {
	return fmt.Sprintf("split: rule %s needs %d kobo but only %d kobo remain", e.RuleID, e.Requested, e.Remaining)
}

// Unwrap allows errors.Is(err, ErrInsufficientFunds).
func (e *InsufficientFundsError) Unwrap() error { return ErrInsufficientFunds }

// Calculate distributes incoming kobo across rules.
//
// Rules are applied in ascending priority order, ties broken by rule id, which
// makes the result independent of input order. Percentage amounts are floored to
// the kobo; the unallocated remainder is returned explicitly and stays in the
// collection wallet. A rule whose computed amount exceeds the funds left is a
// hard error rather than a silent partial payment. The invariant
// Incoming = TotalAllocated + Remainder always holds.
func Calculate(incoming int64, rules []EngineRule) (*EngineResult, error) {
	if incoming <= 0 {
		return nil, ErrInvalidAmount
	}
	ordered := make([]EngineRule, len(rules))
	copy(ordered, rules)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Priority != ordered[j].Priority {
			return ordered[i].Priority < ordered[j].Priority
		}
		return ordered[i].ID.String() < ordered[j].ID.String()
	})

	seen := make(map[uuid.UUID]struct{}, len(ordered))
	res := &EngineResult{IncomingKobo: incoming, Allocations: []EngineAllocation{}}
	remaining := incoming

	for _, r := range ordered {
		if r.ID == uuid.Nil {
			return nil, fmt.Errorf("%w: rule id is required", ErrInvalidRule)
		}
		if _, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate rule id %s", ErrInvalidRule, r.ID)
		}
		seen[r.ID] = struct{}{}

		var desired int64
		switch r.Kind {
		case KindFixed:
			if r.AmountKobo <= 0 || r.PercentageBps != 0 {
				return nil, fmt.Errorf("%w: fixed rule %s must have a positive amount only", ErrInvalidRule, r.ID)
			}
			desired = r.AmountKobo
		case KindPercentage:
			if r.PercentageBps <= 0 || r.PercentageBps > 10000 || r.AmountKobo != 0 {
				return nil, fmt.Errorf("%w: percentage rule %s must have 1..10000 bps only", ErrInvalidRule, r.ID)
			}
			v, err := money.Kobo(incoming).PercentBps(r.PercentageBps)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidRule, err)
			}
			desired = int64(v)
		case KindSavings:
			if (r.AmountKobo > 0) == (r.PercentageBps > 0) {
				return nil, fmt.Errorf("%w: savings rule %s needs exactly one of amount or percentage", ErrInvalidRule, r.ID)
			}
			if r.AmountKobo > 0 {
				desired = r.AmountKobo
			} else {
				if r.PercentageBps > 10000 {
					return nil, fmt.Errorf("%w: savings rule %s percentage out of range", ErrInvalidRule, r.ID)
				}
				v, err := money.Kobo(incoming).PercentBps(r.PercentageBps)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidRule, err)
				}
				desired = int64(v)
			}
		default:
			return nil, fmt.Errorf("%w: unknown kind %q", ErrInvalidRule, r.Kind)
		}

		if desired == 0 {
			continue // e.g. a tiny percentage rounds to zero kobo
		}
		if desired > remaining {
			return nil, &InsufficientFundsError{RuleID: r.ID, Requested: desired, Remaining: remaining}
		}
		kind := AllocationPayout
		if r.Kind == KindSavings {
			kind = AllocationSavings
		}
		res.Allocations = append(res.Allocations, EngineAllocation{
			RuleID: r.ID, Kind: kind, BeneficiaryID: r.BeneficiaryID, AmountKobo: desired,
		})
		res.TotalAllocatedKobo += desired
		remaining -= desired
	}
	res.RemainderKobo = remaining

	// Defence in depth: never return a result that violates conservation.
	if res.TotalAllocatedKobo+res.RemainderKobo != incoming || res.RemainderKobo < 0 || res.TotalAllocatedKobo < 0 {
		return nil, errors.New("split: internal conservation violation")
	}
	return res, nil
}
