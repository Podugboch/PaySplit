// Package worker implements a PostgreSQL-backed job queue and runner. Jobs are
// claimed with FOR UPDATE SKIP LOCKED so any number of workers can run safely.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
)

// Queue persists jobs.
type Queue struct{}

// NewQueue returns a job queue.
func NewQueue() *Queue { return &Queue{} }

// Enqueue inserts a job. When q is a transaction the job commits atomically
// with the business change that produced it.
func (q *Queue) Enqueue(ctx context.Context, querier database.Querier, jobType string, payload any, runAt time.Time) error {
	if jobType == "" {
		return errors.New("worker: job type is required")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("worker: encode payload: %w", err)
	}
	if runAt.IsZero() {
		runAt = time.Now()
	}
	_, err = querier.Exec(ctx, `INSERT INTO jobs (type, payload, run_at) VALUES ($1, $2, $3)`,
		jobType, raw, runAt)
	return database.MapError(err)
}

// Job is a claimed unit of work.
type Job struct {
	ID          uuid.UUID       `json:"id"`
	Type        string          `json:"type"`
	Payload     json.RawMessage `json:"payload"`
	Attempts    int             `json:"attempts"`
	MaxAttempts int             `json:"max_attempts"`
}

// Claim atomically reserves one due job.
func (q *Queue) Claim(ctx context.Context, db *database.DB, workerID string) (*Job, error) {
	var j Job
	err := db.Pool.QueryRow(ctx, `WITH next AS (
			SELECT id FROM jobs
			WHERE status = 'queued' AND run_at <= now()
			ORDER BY run_at, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE jobs j SET status = 'running', locked_at = now(), locked_by = $1,
			attempts = j.attempts + 1, updated_at = now()
		FROM next WHERE j.id = next.id
		RETURNING j.id, j.type, j.payload, j.attempts, j.max_attempts`, workerID).
		Scan(&j.ID, &j.Type, &j.Payload, &j.Attempts, &j.MaxAttempts)
	if err != nil {
		if errors.Is(err, pgxNoRows) {
			return nil, nil
		}
		return nil, database.MapError(err)
	}
	return &j, nil
}

// Complete marks a job succeeded.
func (q *Queue) Complete(ctx context.Context, db *database.DB, id uuid.UUID) error {
	_, err := db.Pool.Exec(ctx, `UPDATE jobs SET status = 'succeeded', locked_at = NULL,
		locked_by = NULL, updated_at = now() WHERE id = $1`, id)
	return database.MapError(err)
}

// Fail records an error and either requeues with backoff or marks the job dead.
func (q *Queue) Fail(ctx context.Context, db *database.DB, id uuid.UUID, jobErr error, attempts, maxAttempts int) error {
	msg := "unknown error"
	if jobErr != nil {
		msg = jobErr.Error()
	}
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	if attempts >= maxAttempts {
		_, err := db.Pool.Exec(ctx, `UPDATE jobs SET status = 'dead', last_error = $2,
			locked_at = NULL, locked_by = NULL, updated_at = now() WHERE id = $1`, id, msg)
		return database.MapError(err)
	}
	backoff := backoffFor(attempts)
	_, err := db.Pool.Exec(ctx, `UPDATE jobs SET status = 'queued', run_at = $3, last_error = $2,
		locked_at = NULL, locked_by = NULL, updated_at = now() WHERE id = $1`,
		id, msg, time.Now().Add(backoff))
	return database.MapError(err)
}

// backoffFor returns exponential backoff capped at ten minutes.
func backoffFor(attempt int) time.Duration {
	d := 5 * time.Second
	for i := 1; i < attempt && d < 10*time.Minute; i++ {
		d *= 2
	}
	if d > 10*time.Minute {
		d = 10 * time.Minute
	}
	return d
}
