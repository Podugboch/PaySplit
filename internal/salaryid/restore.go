package salaryid

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RestoreForExecution restores up to amountKobo of provenance consumed by
// one split execution (oldest consumption entries first), mirroring each
// restored portion back to its original deposit/bucket/profile via
// RestoreAmount. Used when a payout funded from that execution fails
// terminally and its reservation is credited back: eligibility returns
// to exactly where it was consumed from — never silently re-bucketed
// (decision 5). Idempotent per (referencePrefix, entry) by construction
// of RestoreAmount's references; already-restored portions are skipped.
// Returns the total actually restored.
func (s *Service) RestoreForExecution(ctx context.Context, tx pgx.Tx, executionID uuid.UUID, amountKobo int64, referencePrefix string) (int64, error) {
	if amountKobo <= 0 || referencePrefix == "" {
		return 0, ErrInvalidAmount
	}
	rows, err := tx.Query(ctx, `SELECT id FROM provenance_entries
		WHERE split_execution_id = $1
		  AND kind IN ('consume_identified','consume_unconfirmed')
		ORDER BY created_at, id`, executionID)
	if err != nil {
		return 0, database.MapError(err)
	}
	var entryIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, database.MapError(err)
		}
		entryIDs = append(entryIDs, id)
	}
	rows.Close()
	if err := database.MapError(rows.Err()); err != nil {
		return 0, err
	}
	remaining := amountKobo
	var restored int64
	for _, entryID := range entryIDs {
		if remaining <= 0 {
			break
		}
		var already int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
			WHERE kind IN ('restore_identified','restore_unconfirmed')
			  AND reference LIKE '%' || $1`, entryID.String()).Scan(&already); err != nil {
			return 0, database.MapError(err)
		}
		var magnitude int64
		if err := tx.QueryRow(ctx, `SELECT -amount_kobo FROM provenance_entries WHERE id = $1`, entryID).Scan(&magnitude); err != nil {
			return 0, database.MapError(err)
		}
		unrestored := magnitude - already
		if unrestored <= 0 {
			continue
		}
		take := unrestored
		if take > remaining {
			take = remaining
		}
		if _, _, err := s.RestoreAmount(ctx, tx, entryID, take, referencePrefix+":"+entryID.String()); err != nil {
			return 0, err
		}
		restored += take
		remaining -= take
	}
	return restored, nil
}
