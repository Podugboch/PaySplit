// Package worker implements a PostgreSQL-backed job queue and runner. Jobs are
// claimed with FOR UPDATE SKIP LOCKED, held under a time-limited lease with a
// fencing token, and any number of workers can run safely.
package worker

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrLeaseLost is returned when a worker no longer owns the job (its lease
// expired and another worker reclaimed it, or the fencing token changed).
var ErrLeaseLost = errors.New("worker: job lease lost")

// Queue persists jobs.
type Queue struct{}

// NewQueue returns a job queue.
func NewQueue() *Queue { return &Queue{} }

// Enqueue inserts a job and returns its id.
func (q *Queue) Enqueue(ctx context.Context, querier database.Querier, jobType string, payload any, runAt time.Time) error {
	_, err := q.EnqueueReturningID(ctx, querier, jobType, payload, runAt)
	return err
}

// EnqueueReturningID inserts a job and returns its id, for callers that need
// to link another row to the job in the same transaction.
func (q *Queue) EnqueueReturningID(ctx context.Context, querier database.Querier, jobType string, payload any, runAt time.Time) (uuid.UUID, error) {
	if jobType == "" {
		return uuid.Nil, errors.New("worker: job type is required")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return uuid.Nil, fmt.Errorf("worker: encode payload: %w", err)
	}
	if runAt.IsZero() {
		runAt = time.Now()
	}
	var id uuid.UUID
	err = querier.QueryRow(ctx, `INSERT INTO jobs (type, payload, run_at) VALUES ($1, $2, $3) RETURNING id`,
		jobType, raw, runAt).Scan(&id)
	return id, database.MapError(err)
}

// Job is a claimed unit of work.
type Job struct {
	ID           uuid.UUID       `json:"id"`
	Type         string          `json:"type"`
	Payload      json.RawMessage `json:"payload"`
	Attempts     int             `json:"attempts"`
	MaxAttempts  int             `json:"max_attempts"`
	FencingToken int64           `json:"fencing_token"`
}

// Claim atomically reserves one due job and grants a lease. The fencing token
// is incremented so any older worker's writes are rejected.
func (q *Queue) Claim(ctx context.Context, db *database.DB, workerID string, lease time.Duration) (*Job, error) {
	var j Job
	err := db.Pool.QueryRow(ctx, `WITH next AS (
			SELECT id FROM jobs
			WHERE status = 'queued' AND run_at <= now()
			ORDER BY run_at, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE jobs j SET status = 'running', locked_at = now(), locked_by = $1,
			lease_expires_at = now() + ($2 * interval '1 second'),
			heartbeat_at = now(), attempts = j.attempts + 1,
			fencing_token = j.fencing_token + 1, updated_at = now()
		FROM next WHERE j.id = next.id
		RETURNING j.id, j.type, j.payload, j.attempts, j.max_attempts, j.fencing_token`,
		workerID, int64(lease.Seconds())).
		Scan(&j.ID, &j.Type, &j.Payload, &j.Attempts, &j.MaxAttempts, &j.FencingToken)
	if err != nil {
		if errors.Is(err, pgxNoRows) {
			return nil, nil
		}
		return nil, database.MapError(err)
	}
	return &j, nil
}

// Heartbeat extends the lease while a handler is running.
func (q *Queue) Heartbeat(ctx context.Context, db *database.DB, id uuid.UUID, workerID string, fencing int64, lease time.Duration) error {
	tag, err := db.Pool.Exec(ctx, `UPDATE jobs
		SET lease_expires_at = now() + ($5 * interval '1 second'), heartbeat_at = now(), updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2 AND fencing_token = $3`,
		id, workerID, fencing, 0, int64(lease.Seconds()))
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Complete marks a job succeeded, but only for the current lease owner.
func (q *Queue) Complete(ctx context.Context, db *database.DB, id uuid.UUID, workerID string, fencing int64) error {
	tag, err := db.Pool.Exec(ctx, `UPDATE jobs SET status = 'succeeded', locked_at = NULL,
		locked_by = NULL, lease_expires_at = NULL, updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2 AND fencing_token = $3`, id, workerID, fencing)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Defer returns a claimed job to the queue WITHOUT consuming an attempt
// (Phase 20 recovery quarantine): the job stays queued for runAt with its
// attempts unchanged, lease fields cleared. Fenced like Complete/Fail — a
// worker that lost its lease cannot defer. The fencing token is retained;
// the next claim bumps it, and completion requires status='running', so a
// deferred job can never be completed by this worker afterwards.
func (q *Queue) Defer(ctx context.Context, db *database.DB, id uuid.UUID, workerID string, fencing int64, runAt time.Time) error {
	tag, err := db.Pool.Exec(ctx, `UPDATE jobs SET status = 'queued', run_at = $4,
		last_error = 'deferred: recovery quarantine', locked_at = NULL, locked_by = NULL,
		lease_expires_at = NULL, updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2 AND fencing_token = $3`,
		id, workerID, fencing, runAt)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Fail records an error and either requeues with jittered backoff or marks the
// job dead. It is fenced: a worker that lost its lease cannot write.
func (q *Queue) Fail(ctx context.Context, db *database.DB, id uuid.UUID, workerID string, fencing int64, jobErr error, attempts, maxAttempts int) error {
	msg := "unknown error"
	if jobErr != nil {
		msg = jobErr.Error()
	}
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	var status string
	var runAt time.Time
	if attempts >= maxAttempts {
		status = "dead"
	} else {
		status = "queued"
		runAt = time.Now().Add(jitteredBackoff(attempts))
	}
	tag, err := db.Pool.Exec(ctx, `UPDATE jobs SET status = $4, run_at = CASE WHEN $4 = 'queued' THEN $5 ELSE run_at END,
		last_error = $6, locked_at = NULL, locked_by = NULL, lease_expires_at = NULL, updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2 AND fencing_token = $3`,
		id, workerID, fencing, status, runAt, msg)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// ReclaimStale requeues or kills running jobs whose lease expired. The fencing
// token is bumped so the previous worker can never complete the job.
func (q *Queue) ReclaimStale(ctx context.Context, db *database.DB, limit int) (int, error) {
	reclaimed := 0
	err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, attempts, max_attempts, fencing_token FROM jobs
			WHERE status = 'running' AND lease_expires_at < now()
			ORDER BY lease_expires_at LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
		if err != nil {
			return database.MapError(err)
		}
		type stale struct {
			id       uuid.UUID
			attempts int
			max      int
			fencing  int64
		}
		var items []stale
		for rows.Next() {
			var s stale
			if err := rows.Scan(&s.id, &s.attempts, &s.max, &s.fencing); err != nil {
				rows.Close()
				return database.MapError(err)
			}
			items = append(items, s)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return database.MapError(err)
		}
		for _, s := range items {
			status := "queued"
			if s.attempts >= s.max {
				status = "dead"
			}
			if _, err := tx.Exec(ctx, `UPDATE jobs SET status = $2, run_at = now(),
				locked_at = NULL, locked_by = NULL, lease_expires_at = NULL,
				fencing_token = fencing_token + 1,
				last_error = COALESCE(last_error, 'worker lease expired'), updated_at = now()
				WHERE id = $1`, s.id, status); err != nil {
				return database.MapError(err)
			}
			if err := recordEvent(ctx, tx, s.id, "lease_reclaimed", "", s.fencing,
				"lease expired; previous worker fenced out; new status "+status); err != nil {
				return err
			}
			reclaimed++
		}
		return nil
	})
	return reclaimed, err
}

// ListDead returns dead-letter jobs for inspection.
func (q *Queue) ListDead(ctx context.Context, db *database.DB, limit int) ([]Job, error) {
	rows, err := db.Pool.Query(ctx, `SELECT id, type, payload, attempts, max_attempts, fencing_token
		FROM jobs WHERE status = 'dead' ORDER BY updated_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Job, 0)
	for rows.Next() {
		var j Job
		if err := rows.Scan(&j.ID, &j.Type, &j.Payload, &j.Attempts, &j.MaxAttempts, &j.FencingToken); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, j)
	}
	return out, database.MapError(rows.Err())
}

// RequeueDead moves a dead-letter job back to the queue with a fresh attempt
// budget and a new fencing token. The action is audited.
func (q *Queue) RequeueDead(ctx context.Context, db *database.DB, id uuid.UUID, actor string) error {
	return db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return q.RequeueDeadTx(ctx, tx, id, actor)
	})
}

// RequeueDeadTx resets a dead job inside the caller's transaction
// (Phase 13: composed with permission revalidation + chained audit).
func (q *Queue) RequeueDeadTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, actor string) error {
	var fencing int64
	err := tx.QueryRow(ctx, `UPDATE jobs SET status = 'queued', attempts = 0, run_at = now(),
		fencing_token = fencing_token + 1, updated_at = now()
		WHERE id = $1 AND status = 'dead' RETURNING fencing_token`, id).Scan(&fencing)
	if err != nil {
		return database.MapError(err)
	}
	return recordEvent(ctx, tx, id, "dead_letter_requeued", actor, fencing, "operator requeued dead-letter job")
}

// recordEvent appends an immutable job audit event.
func recordEvent(ctx context.Context, q database.Querier, jobID uuid.UUID, event, workerID string, fencing int64, detail string) error {
	_, err := q.Exec(ctx, `INSERT INTO job_events (job_id, event, worker_id, fencing_token, detail)
		VALUES ($1, $2, $3, $4, $5)`, jobID, event, workerID, fencing, detail)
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

// jitterInt64 returns a crypto/rand int in [0,n) (retry jitter).
func jitterInt64(n int64) int64 {
	if n <= 1 {
		return 0
	}
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(b[:]) % uint64(n)) // #nosec G115 -- modulo result is < n (int64-bounded) by construction
}

// jitteredBackoff adds up to 20% random jitter to avoid retry storms.
func jitteredBackoff(attempt int) time.Duration {
	d := backoffFor(attempt)
	if d <= 0 {
		return d
	}
	return d + time.Duration(jitterInt64(int64(d/5)+1))
}
