package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var pgxNoRows = pgx.ErrNoRows

// HandlerFunc processes one job payload.
type HandlerFunc func(ctx context.Context, payload json.RawMessage) error

// Runner claims and executes jobs concurrently.
type Runner struct {
	db          *database.DB
	queue       *Queue
	handlers    map[string]HandlerFunc
	workerID    string
	concurrency int
	poll        time.Duration
	log         *slog.Logger
	wg          sync.WaitGroup
}

// NewRunner builds a job runner.
func NewRunner(db *database.DB, queue *Queue, concurrency int, poll time.Duration, log *slog.Logger) *Runner {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Runner{
		db: db, queue: queue, handlers: make(map[string]HandlerFunc),
		workerID: "worker-" + uuid.NewString()[:8], concurrency: concurrency, poll: poll, log: log,
	}
}

// Register binds a job type to its handler.
func (r *Runner) Register(jobType string, h HandlerFunc) {
	r.handlers[jobType] = h
}

// Run processes jobs until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	for i := 0; i < r.concurrency; i++ {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.loop(ctx)
		}()
	}
	r.wg.Wait()
}

func (r *Runner) loop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		worked, err := r.RunOnce(ctx)
		if err != nil {
			r.log.Error("worker_claim_failed", "error", err)
		}
		if !worked {
			select {
			case <-ctx.Done():
				return
			case <-time.After(r.poll):
			}
		}
	}
}

// RunOnce claims and handles at most one job. It reports whether a job ran.
func (r *Runner) RunOnce(ctx context.Context) (bool, error) {
	job, err := r.queue.Claim(ctx, r.db, r.workerID)
	if err != nil {
		return false, err
	}
	if job == nil {
		return false, nil
	}
	h, ok := r.handlers[job.Type]
	if !ok {
		err := fmt.Errorf("no handler registered for job type %q", job.Type)
		_ = r.queue.Fail(ctx, r.db, job.ID, err, job.Attempts, job.MaxAttempts)
		return true, err
	}
	r.log.Info("job_started", "job_id", job.ID, "type", job.Type, "attempt", job.Attempts)
	err = r.invoke(ctx, h, job.Payload)
	if err != nil {
		r.log.Warn("job_failed", "job_id", job.ID, "type", job.Type, "error", err)
		_ = r.queue.Fail(ctx, r.db, job.ID, err, job.Attempts, job.MaxAttempts)
		return true, err
	}
	if err := r.queue.Complete(ctx, r.db, job.ID); err != nil {
		return true, err
	}
	r.log.Info("job_succeeded", "job_id", job.ID, "type", job.Type)
	return true, nil
}

func (r *Runner) invoke(ctx context.Context, h HandlerFunc, payload json.RawMessage) (err error) {
	defer func() {
		if p := recover(); p != nil {
			r.log.Error("job_panic", "panic", p, "stack", string(debug.Stack()))
			err = errors.New("job handler panicked")
		}
	}()
	return h(ctx, payload)
}
