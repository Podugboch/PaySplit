package scheduler

import (
	"context"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists schedules.
type Repository struct{}

// NewRepository returns a schedule repository.
func NewRepository() *Repository { return &Repository{} }

const columns = `id, user_id, frequency, day_of_month, amount_kobo, next_run_at, last_run_at,
	is_active, created_at, updated_at, allow_partial_distribution, payroll_source_id`

func scan(row pgx.Row) (*Schedule, error) {
	var s Schedule
	err := row.Scan(&s.ID, &s.UserID, &s.Frequency, &s.DayOfMonth, &s.AmountKobo, &s.NextRunAt,
		&s.LastRunAt, &s.IsActive, &s.CreatedAt, &s.UpdatedAt, &s.AllowPartialDistribution, &s.PayrollSourceID)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &s, nil
}

// Create inserts a schedule.
func (r *Repository) Create(ctx context.Context, q database.Querier, s *Schedule) error {
	err := q.QueryRow(ctx, `INSERT INTO salary_schedules
		(user_id, frequency, day_of_month, amount_kobo, next_run_at, is_active, allow_partial_distribution, payroll_source_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at, updated_at`,
		s.UserID, s.Frequency, s.DayOfMonth, s.AmountKobo, s.NextRunAt, s.IsActive, s.AllowPartialDistribution, s.PayrollSourceID).
		Scan(&s.ID, &s.CreatedAt, &s.UpdatedAt)
	return database.MapError(err)
}

// GetForUser loads a schedule enforcing ownership.
func (r *Repository) GetForUser(ctx context.Context, q database.Querier, id, userID uuid.UUID) (*Schedule, error) {
	return scan(q.QueryRow(ctx, `SELECT `+columns+` FROM salary_schedules WHERE id = $1 AND user_id = $2`, id, userID))
}

// GetByID loads any schedule (worker).
func (r *Repository) GetByID(ctx context.Context, q database.Querier, id uuid.UUID) (*Schedule, error) {
	return scan(q.QueryRow(ctx, `SELECT `+columns+` FROM salary_schedules WHERE id = $1`, id))
}

// List returns a user's schedules.
func (r *Repository) List(ctx context.Context, q database.Querier, userID uuid.UUID) ([]Schedule, error) {
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM salary_schedules WHERE user_id = $1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Schedule, 0)
	for rows.Next() {
		s, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, database.MapError(rows.Err())
}

// Update changes mutable schedule fields.
func (r *Repository) Update(ctx context.Context, q database.Querier, s *Schedule) (*Schedule, error) {
	return scan(q.QueryRow(ctx, `UPDATE salary_schedules SET
		frequency = $3, day_of_month = $4, amount_kobo = $5, next_run_at = $6,
		is_active = $7, allow_partial_distribution = $8, payroll_source_id = $9, updated_at = now()
		WHERE id = $1 AND user_id = $2 RETURNING `+columns,
		s.ID, s.UserID, s.Frequency, s.DayOfMonth, s.AmountKobo, s.NextRunAt, s.IsActive, s.AllowPartialDistribution, s.PayrollSourceID))
}

// Delete removes a schedule.
func (r *Repository) Delete(ctx context.Context, q database.Querier, id, userID uuid.UUID) error {
	tag, err := q.Exec(ctx, `DELETE FROM salary_schedules WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// ClaimDue locks due schedules with SKIP LOCKED, advances them and returns the
// claimed rows. Only one scheduler instance can claim a given occurrence.
func (r *Repository) ClaimDue(ctx context.Context, q database.Querier, now time.Time, limit int) ([]Schedule, error) {
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM salary_schedules
		WHERE is_active AND next_run_at <= $1
		ORDER BY next_run_at
		LIMIT $2
		FOR UPDATE SKIP LOCKED`, now, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Schedule, 0)
	for rows.Next() {
		s, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, database.MapError(rows.Err())
}

// Advance moves a claimed schedule to its next occurrence.
func (r *Repository) Advance(ctx context.Context, q database.Querier, id uuid.UUID, next, last time.Time) error {
	_, err := q.Exec(ctx, `UPDATE salary_schedules SET next_run_at = $2, last_run_at = $3, updated_at = now()
		WHERE id = $1`, id, next, last)
	return database.MapError(err)
}
