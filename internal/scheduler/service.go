package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/recovery"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Enqueuer persists background jobs.
type Enqueuer interface {
	Enqueue(ctx context.Context, q database.Querier, jobType string, payload any, runAt time.Time) error
}

// Service implements schedule management and due claiming.
type Service struct {
	db    *database.DB
	repo  *Repository
	queue Enqueuer
	log   *slog.Logger
	gate  *recovery.Gate
}

// SetRecoveryGate installs the Phase 20 quarantine gate: RunDue refuses to
// claim/enqueue distributions while quarantined.
func (s *Service) SetRecoveryGate(g *recovery.Gate) { s.gate = g }

// NewService wires schedules.
func NewService(db *database.DB, repo *Repository, queue Enqueuer, log *slog.Logger) *Service {
	return &Service{db: db, repo: repo, queue: queue, log: log}
}

// Input is a create/update payload.
type Input struct {
	Frequency  *string
	DayOfMonth *int
	AmountKobo *int64
	IsActive   *bool
	// Phase 10C.3 (additive): partial-execution preference and payroll
	// profile scope. On update, nil PayrollSourceID means unchanged
	// (clearing a profile is not supported in this phase).
	AllowPartialDistribution *bool
	PayrollSourceID          *uuid.UUID
}

// Create adds a schedule.
func (s *Service) Create(ctx context.Context, userID uuid.UUID, in Input) (*Schedule, error) {
	if in.Frequency == nil {
		return nil, ErrInvalidSchedule
	}
	if err := Validate(*in.Frequency, in.DayOfMonth, in.AmountKobo); err != nil {
		return nil, err
	}
	sched := &Schedule{
		UserID: userID, Frequency: *in.Frequency, DayOfMonth: in.DayOfMonth,
		AmountKobo: in.AmountKobo, NextRunAt: FirstRun(time.Now(), *in.Frequency, in.DayOfMonth),
		IsActive: true, PayrollSourceID: in.PayrollSourceID,
	}
	if in.IsActive != nil {
		sched.IsActive = *in.IsActive
	}
	if in.AllowPartialDistribution != nil {
		sched.AllowPartialDistribution = *in.AllowPartialDistribution
	}
	if err := s.repo.Create(ctx, s.db.Pool, sched); err != nil {
		return nil, err
	}
	return sched, nil
}

// Update changes a schedule.
func (s *Service) Update(ctx context.Context, userID, id uuid.UUID, in Input) (*Schedule, error) {
	sched, err := s.repo.GetForUser(ctx, s.db.Pool, id, userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	recompute := false
	if in.Frequency != nil && *in.Frequency != sched.Frequency {
		sched.Frequency, recompute = *in.Frequency, true
	}
	if in.DayOfMonth != nil {
		sched.DayOfMonth, recompute = in.DayOfMonth, true
	}
	if in.AmountKobo != nil {
		sched.AmountKobo = in.AmountKobo
	}
	if in.IsActive != nil {
		sched.IsActive = *in.IsActive
	}
	if in.AllowPartialDistribution != nil {
		sched.AllowPartialDistribution = *in.AllowPartialDistribution
	}
	if in.PayrollSourceID != nil {
		sched.PayrollSourceID = in.PayrollSourceID
	}
	if err := Validate(sched.Frequency, sched.DayOfMonth, sched.AmountKobo); err != nil {
		return nil, err
	}
	if recompute {
		sched.NextRunAt = FirstRun(time.Now(), sched.Frequency, sched.DayOfMonth)
	}
	return s.repo.Update(ctx, s.db.Pool, sched)
}

// List returns a user's schedules.
func (s *Service) List(ctx context.Context, userID uuid.UUID) ([]Schedule, error) {
	return s.repo.List(ctx, s.db.Pool, userID)
}

// Delete removes a schedule.
func (s *Service) Delete(ctx context.Context, userID, id uuid.UUID) error {
	err := s.repo.Delete(ctx, s.db.Pool, id, userID)
	if errors.Is(err, database.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// RunDue claims due schedules and enqueues one job per occurrence. The row
// lock plus next_run_at advance makes duplicate execution impossible even with
// multiple scheduler instances.
func (s *Service) RunDue(ctx context.Context, limit int) (int, error) {
	if s.gate != nil {
		if err := s.gate.RequireFinancialAllowed(ctx); err != nil {
			return 0, err
		}
	}
	if s.queue == nil {
		return 0, errors.New("scheduler: no job queue configured")
	}
	claimed := 0
	err := s.db.RetryTx(ctx, pgx.TxOptions{}, 3, func(tx pgx.Tx) error {
		// Final acceptance §D race 7: FOR SHARE inside the claim tx so a
		// quarantine activating after the entry check cannot claim and
		// enqueue distributions (claimed schedules are not silently
		// advanced during quarantine; they remain due after clearance).
		if s.gate != nil {
			if err := s.gate.RequireFinancialAllowedTx(ctx, tx); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		due, err := s.repo.ClaimDue(ctx, tx, now, limit)
		if err != nil {
			return err
		}
		for _, sched := range due {
			next := NextRun(sched.NextRunAt, sched.Frequency, sched.DayOfMonth, now)
			if err := s.repo.Advance(ctx, tx, sched.ID, next, now); err != nil {
				return err
			}
			if err := s.queue.Enqueue(ctx, tx, JobRunSchedule,
				map[string]any{"schedule_id": sched.ID}, now); err != nil {
				return err
			}
			claimed++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if claimed > 0 {
		s.log.Info("claimed due schedules", "count", claimed)
	}
	return claimed, nil
}
