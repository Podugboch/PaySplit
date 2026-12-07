package resilience

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// BreakerSnapshot is the shared circuit-breaker state row.
type BreakerSnapshot struct {
	State          BreakerState
	Failures       int
	Successes      int
	OpenedUntil    *time.Time
	ProbeClaimedAt *time.Time
}

// BreakerStore persists circuit-breaker state so all application instances
// share one view (Phase 7 distributed coordination). Implementations must
// make the Try* transitions atomic compare-and-swap operations.
type BreakerStore interface {
	Load(ctx context.Context, provider, operation string) (BreakerSnapshot, bool, error)
	AddFailure(ctx context.Context, provider, operation string) (BreakerSnapshot, error)
	AddSuccess(ctx context.Context, provider, operation string) (BreakerSnapshot, error)
	TryOpen(ctx context.Context, provider, operation string, now time.Time, recovery time.Duration) (bool, error)
	TryHalfOpen(ctx context.Context, provider, operation string, now time.Time) (bool, error)
	ClaimProbe(ctx context.Context, provider, operation string, now time.Time) (bool, error)
	TryClose(ctx context.Context, provider, operation string, successThreshold int) (bool, error)
	Reset(ctx context.Context, provider, operation string) error
}

// PGStore is a PostgreSQL-backed BreakerStore (table circuit_breaker_state,
// migration 00011).
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore builds a PostgreSQL breaker store.
func NewPGStore(pool *pgxpool.Pool) *PGStore { return &PGStore{pool: pool} }

const breakerColumns = `state, failures, successes, opened_until, probe_claimed_at`

func scanSnapshot(row interface{ Scan(...any) error }) (BreakerSnapshot, error) {
	var s BreakerSnapshot
	var state string
	if err := row.Scan(&state, &s.Failures, &s.Successes, &s.OpenedUntil, &s.ProbeClaimedAt); err != nil {
		return BreakerSnapshot{}, err
	}
	s.State = BreakerState(state)
	return s, nil
}

func (s *PGStore) Load(ctx context.Context, provider, operation string) (BreakerSnapshot, bool, error) {
	snap, err := scanSnapshot(s.pool.QueryRow(ctx,
		`SELECT `+breakerColumns+` FROM circuit_breaker_state WHERE provider=$1 AND operation=$2`, provider, operation))
	if err != nil {
		if err == pgx.ErrNoRows {
			return BreakerSnapshot{}, false, nil
		}
		return BreakerSnapshot{}, false, err
	}
	return snap, true, nil
}

func (s *PGStore) AddFailure(ctx context.Context, provider, operation string) (BreakerSnapshot, error) {
	return scanSnapshot(s.pool.QueryRow(ctx, `INSERT INTO circuit_breaker_state (provider, operation, state, failures, successes, updated_at)
		VALUES ($1, $2, 'closed', 1, 0, now())
		ON CONFLICT (provider, operation) DO UPDATE SET
			failures = CASE WHEN circuit_breaker_state.state = 'closed' THEN circuit_breaker_state.failures + 1 ELSE circuit_breaker_state.failures END,
			successes = 0, updated_at = now()
		RETURNING `+breakerColumns, provider, operation))
}

func (s *PGStore) AddSuccess(ctx context.Context, provider, operation string) (BreakerSnapshot, error) {
	return scanSnapshot(s.pool.QueryRow(ctx, `INSERT INTO circuit_breaker_state (provider, operation, state, failures, successes, updated_at)
		VALUES ($1, $2, 'closed', 0, 1, now())
		ON CONFLICT (provider, operation) DO UPDATE SET
			failures = CASE WHEN circuit_breaker_state.state = 'closed' THEN 0 ELSE circuit_breaker_state.failures END,
			successes = CASE WHEN circuit_breaker_state.state = 'half_open' THEN circuit_breaker_state.successes + 1 ELSE circuit_breaker_state.successes END,
			updated_at = now()
		RETURNING `+breakerColumns, provider, operation))
}

func (s *PGStore) TryOpen(ctx context.Context, provider, operation string, now time.Time, recovery time.Duration) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE circuit_breaker_state
		SET state='open', opened_until=$3, probe_claimed_at=NULL, successes=0, updated_at=now()
		WHERE provider=$1 AND operation=$2 AND (state <> 'open' OR opened_until IS NULL OR opened_until <= $4)`,
		provider, operation, now.Add(recovery), now)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	// No row yet: create it already-open.
	_, err = s.pool.Exec(ctx, `INSERT INTO circuit_breaker_state (provider, operation, state, failures, successes, opened_until, updated_at)
		VALUES ($1, $2, 'open', 0, 0, $3, now())
		ON CONFLICT (provider, operation) DO NOTHING`, provider, operation, now.Add(recovery))
	return err == nil, err
}

// TryHalfOpen atomically transitions open->half_open after the recovery
// period and claims the first probe slot.
func (s *PGStore) TryHalfOpen(ctx context.Context, provider, operation string, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE circuit_breaker_state
		SET state='half_open', successes=0, probe_claimed_at=$3, updated_at=now()
		WHERE provider=$1 AND operation=$2 AND state='open' AND opened_until IS NOT NULL AND opened_until <= $3`,
		provider, operation, now)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ClaimProbe claims a half-open probe slot (single claim within 30s).
func (s *PGStore) ClaimProbe(ctx context.Context, provider, operation string, now time.Time) (bool, error) {
	// Cutoff computed in Go: an untyped $3 here can be inferred as interval
	// by PostgreSQL, breaking the comparison.
	tag, err := s.pool.Exec(ctx, `UPDATE circuit_breaker_state
		SET probe_claimed_at=$3, updated_at=now()
		WHERE provider=$1 AND operation=$2 AND state='half_open'
		  AND (probe_claimed_at IS NULL OR probe_claimed_at < $4)`,
		provider, operation, now, now.Add(-30*time.Second))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *PGStore) TryClose(ctx context.Context, provider, operation string, successThreshold int) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE circuit_breaker_state
		SET state='closed', failures=0, successes=0, opened_until=NULL, probe_claimed_at=NULL, updated_at=now()
		WHERE provider=$1 AND operation=$2 AND state='half_open' AND successes >= $3`,
		provider, operation, successThreshold)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *PGStore) Reset(ctx context.Context, provider, operation string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO circuit_breaker_state (provider, operation, state, failures, successes, updated_at)
		VALUES ($1, $2, 'closed', 0, 0, now())
		ON CONFLICT (provider, operation) DO UPDATE SET
			state='closed', failures=0, successes=0, opened_until=NULL, probe_claimed_at=NULL, updated_at=now()`,
		provider, operation)
	return err
}
