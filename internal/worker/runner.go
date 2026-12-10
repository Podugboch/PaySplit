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
	"github.com/Podugboch/PaySplit/internal/recovery"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var pgxNoRows = pgx.ErrNoRows

// HandlerFunc processes one job payload.
type HandlerFunc func(ctx context.Context, payload json.RawMessage) error

// Runner claims and executes jobs concurrently under a renewable lease.
type Runner struct {
	db           *database.DB
	queue        *Queue
	handlers     map[string]HandlerFunc
	workerID     string
	concurrency  int
	poll         time.Duration
	lease        time.Duration
	heartbeat    time.Duration
	drainTimeout time.Duration
	jobTimeout   time.Duration
	onLeaseLost  func(Authority)
	log          *slog.Logger
	wg           sync.WaitGroup
	gate         *recovery.Gate
}

// WithRecoveryGate installs the Phase 20 quarantine gate: while the
// database is quarantined, financial job types are deferred (attempts
// preserved) instead of executed. Non-financial jobs (integrity monitor,
// notifications) proceed so verification can run during quarantine.
func (r *Runner) WithRecoveryGate(g *recovery.Gate) *Runner {
	r.gate = g
	return r
}

// WithLeaseLostHook registers a best-effort observer invoked when a
// running job loses its lease (used for throttled protected audit).
func (r *Runner) WithLeaseLostHook(fn func(Authority)) *Runner {
	r.onLeaseLost = fn
	return r
}

// WithJobTimeout bounds each handler execution (0 = no explicit timeout;
// the lease heartbeat still fences stale workers). Timed-out handlers are
// failed and retried/backed-off like other job errors.
func (r *Runner) WithJobTimeout(d time.Duration) *Runner {
	r.jobTimeout = d
	return r
}

// NewRunner builds a job runner. Heartbeat must be shorter than the lease.
func NewRunner(db *database.DB, queue *Queue, concurrency int, poll, lease, heartbeat, drainTimeout time.Duration, log *slog.Logger) *Runner {
	if concurrency < 1 {
		concurrency = 1
	}
	if lease <= 0 {
		lease = time.Minute
	}
	if heartbeat <= 0 || heartbeat >= lease {
		heartbeat = lease / 3
	}
	if drainTimeout <= 0 {
		drainTimeout = 30 * time.Second
	}
	return &Runner{
		db: db, queue: queue, handlers: make(map[string]HandlerFunc),
		workerID: "worker-" + uuid.NewString()[:8], concurrency: concurrency, poll: poll,
		lease: lease, heartbeat: heartbeat, drainTimeout: drainTimeout, log: log,
	}
}

// Register binds a job type to its handler.
func (r *Runner) Register(jobType string, h HandlerFunc) {
	r.handlers[jobType] = h
}

// Run processes jobs until ctx is cancelled, then drains in-flight handlers
// for at most drainTimeout.
func (r *Runner) Run(ctx context.Context) {
	for i := 0; i < r.concurrency; i++ {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.loop(ctx)
		}()
	}
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		select {
		case <-done:
		case <-time.After(r.drainTimeout):
			r.log.Warn("worker_drain_timeout", "timeout", r.drainTimeout)
		}
	}
}

func (r *Runner) loop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		worked, err := r.RunOnce(ctx)
		if err != nil && !errors.Is(err, ErrLeaseLost) {
			r.log.Error("worker_job_error", "error", err)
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
	job, err := r.queue.Claim(ctx, r.db, r.workerID, r.lease)
	if err != nil {
		return false, err
	}
	if job == nil {
		return false, nil
	}
	h, ok := r.handlers[job.Type]
	if !ok {
		err := fmt.Errorf("no handler registered for job type %q", job.Type)
		_ = r.queue.Fail(ctx, r.db, job.ID, r.workerID, job.FencingToken, err, job.Attempts, job.MaxAttempts)
		return true, err
	}
	// Phase 20 quarantine: financial jobs are deferred (attempts preserved)
	// while the database is in recovery quarantine. The claim above is
	// released via the fenced Defer; the handler never runs, so no provider
	// call, reservation, or credit can happen from a restored snapshot.
	if r.gate != nil && recovery.IsFinancialJob(job.Type) {
		if gerr := r.gate.RequireFinancialAllowed(ctx); gerr != nil {
			deferCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			derr := r.queue.Defer(deferCtx, r.db, job.ID, r.workerID, job.FencingToken, time.Now().Add(30*time.Second))
			cancel()
			if derr != nil {
				r.log.Warn("quarantine_defer_failed", "job_id", job.ID, "type", job.Type, "error", derr)
				return true, derr
			}
			r.log.Info("job_deferred_quarantine", "job_id", job.ID, "type", job.Type)
			return true, nil
		}
	}
	r.log.Info("job_started", "job_id", job.ID, "type", job.Type, "attempt", job.Attempts, "fencing_token", job.FencingToken)

	hbCtx, hbCancel := context.WithCancel(context.WithoutCancel(ctx))
	defer hbCancel()

	// Phase 18: the handler runs under its durable claim authority.
	// Lease loss cancels the handler context (cooperative containment);
	// financial mutation boundaries re-validate authority in-tx, so
	// cancellation is defence-in-depth, not the fencing mechanism.
	handlerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.drainTimeout)
	handlerCtx = ContextWithAuthority(handlerCtx, Authority{
		JobID: job.ID, JobType: job.Type, WorkerID: r.workerID, FencingToken: job.FencingToken,
	})
	go r.heartbeatLoop(hbCtx, job, func() {
		cancel()
		if r.onLeaseLost != nil {
			r.onLeaseLost(Authority{JobID: job.ID, JobType: job.Type, WorkerID: r.workerID, FencingToken: job.FencingToken})
		}
	})

	// In-flight work is detached from shutdown so it can drain safely.
	err = r.invoke(handlerCtx, h, job.Payload)
	cancel()

	// Completion writes are fenced and must not use the cancelled ctx.
	finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer finishCancel()
	if err != nil {
		r.log.Warn("job_failed", "job_id", job.ID, "type", job.Type, "error", err)
		if ferr := r.queue.Fail(finishCtx, r.db, job.ID, r.workerID, job.FencingToken, err, job.Attempts, job.MaxAttempts); ferr != nil {
			return true, ferr
		}
		return true, err
	}
	if err := r.queue.Complete(finishCtx, r.db, job.ID, r.workerID, job.FencingToken); err != nil {
		return true, err
	}
	r.log.Info("job_succeeded", "job_id", job.ID, "type", job.Type, "fencing_token", job.FencingToken)
	return true, nil
}

func (r *Runner) heartbeatLoop(ctx context.Context, job *Job, onLost func()) {
	ticker := time.NewTicker(r.heartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.queue.Heartbeat(ctx, r.db, job.ID, r.workerID, job.FencingToken, r.lease); err != nil {
				r.log.Warn("worker_heartbeat_failed", "job_id", job.ID, "error", err)
				if errors.Is(err, ErrLeaseLost) {
					if onLost != nil {
						onLost()
					}
					return
				}
			}
		}
	}
}

func (r *Runner) invoke(ctx context.Context, h HandlerFunc, payload json.RawMessage) (err error) {
	if r.jobTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.jobTimeout)
		defer cancel()
	}
	defer func() {
		if p := recover(); p != nil {
			r.log.Error("job_panic", "panic", p, "stack", string(debug.Stack()))
			err = errors.New("job handler panicked")
		}
	}()
	return h(ctx, payload)
}
