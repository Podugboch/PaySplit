package salaryid

import (
	"context"
	"errors"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/jackc/pgx/v5"
)

// SuspensionGeneration returns the monotonic generation of the durable
// suspension control row (Phase 14 acceptance §M: resume approvals bind
// to the generation they were approved against, so an older approval
// cannot override a newer emergency suspension).
func (s *Service) SuspensionGeneration(ctx context.Context, q database.Querier) (int64, error) {
	var gen int64
	err := q.QueryRow(ctx, `SELECT COALESCE(generation, 0) FROM system_controls WHERE key = $1`, AutoDistributionSuspendedKey).Scan(&gen)
	if err != nil {
		return 0, database.MapError(err)
	}
	return gen, nil
}

// AutoDistributionSuspendedKey is the system_controls row key for the
// global automatic-distribution suspension (Phase 10D.1).
const AutoDistributionSuspendedKey = "auto_distribution_suspended"

// AutoDistributionSuspended reads the durable DB-coordinated suspension
// flag. A missing row (pre-00015 schema tolerance) reads as not
// suspended; any other read error is returned for the caller to fail
// closed on.
func (s *Service) AutoDistributionSuspended(ctx context.Context, q database.Querier) (bool, error) {
	var suspended bool
	err := q.QueryRow(ctx, `SELECT suspended FROM system_controls WHERE key = $1`,
		AutoDistributionSuspendedKey).Scan(&suspended)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, database.MapError(err)
	}
	return suspended, nil
}

// SetAutoDistributionSuspended upserts the durable suspension flag.
// Callers run this inside their own transaction (admin endpoint tx).
func (s *Service) SetAutoDistributionSuspended(ctx context.Context, tx pgx.Tx, suspended bool, actor, reason string) error {
	_, err := tx.Exec(ctx, `INSERT INTO system_controls (key, suspended, reason, updated_by)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (key) DO UPDATE SET suspended = EXCLUDED.suspended,
			reason = EXCLUDED.reason, updated_by = EXCLUDED.updated_by, updated_at = now()`,
		AutoDistributionSuspendedKey, suspended, reason, actor)
	return database.MapError(err)
}
