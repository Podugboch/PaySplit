package tests

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/worker"
)

// A worker that claims a job and dies before completing it must have its job
// reclaimed after the lease expires, and the original worker must be fenced
// out if it resumes.
func TestWorkerCrashAfterClaimIsReclaimedAndFenced(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx
	q := h.app.Queue
	lease := 2 * time.Second

	if err := q.Enqueue(ctx, h.db.Pool, "phase2_test", map[string]any{"n": 1}, time.Now()); err != nil {
		t.Fatal(err)
	}
	deadJob, err := q.Claim(ctx, h.db, "worker-dead", lease)
	if err != nil || deadJob == nil {
		t.Fatalf("claim: %v %v", deadJob, err)
	}
	// The "crashed" worker never completes. Before the lease expires nothing is
	// reclaimable.
	if n, err := q.ReclaimStale(ctx, h.db, 10); err != nil || n != 0 {
		t.Fatalf("reclaim before expiry = %d, %v", n, err)
	}
	time.Sleep(lease + 200*time.Millisecond)
	if n, err := q.ReclaimStale(ctx, h.db, 10); err != nil || n != 1 {
		t.Fatalf("reclaim after expiry = %d, %v", n, err)
	}

	// A live worker picks the job up with a new fencing token.
	liveJob, err := q.Claim(ctx, h.db, "worker-live", lease)
	if err != nil || liveJob == nil || liveJob.ID != deadJob.ID {
		t.Fatalf("live claim: %v %v", liveJob, err)
	}
	if liveJob.FencingToken <= deadJob.FencingToken {
		t.Fatalf("fencing token not advanced: %d -> %d", deadJob.FencingToken, liveJob.FencingToken)
	}
	// The original worker resumes and must fail to complete the job.
	if err := q.Complete(ctx, h.db, deadJob.ID, "worker-dead", deadJob.FencingToken); err != worker.ErrLeaseLost {
		t.Fatalf("stale worker complete = %v, want ErrLeaseLost", err)
	}
	if err := q.Complete(ctx, h.db, liveJob.ID, "worker-live", liveJob.FencingToken); err != nil {
		t.Fatalf("live worker complete: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM jobs WHERE id = $1 AND status = 'succeeded'`, liveJob.ID); n != 1 {
		t.Fatalf("job not succeeded once")
	}
}

// A worker crash during financial processing must leave the financial state
// recoverable: the reclaimed job reruns and the payout settles exactly once.
func TestWorkerCrashDuringFinancialProcessingRecoversOnce(t *testing.T) {
	h := newHarness(t)
	email := "crash-fin@example.com"
	_, userID := setupPayoutCase(t, h, email)

	// Deliver the deposit and run its job so the payout and its queued
	// process_payout job exist.
	h.sendDeposit("crash_fin_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "crash_fin_ref")
	// Run jobs until the payout job exists (webhook, classify, deposit —
	// exact count is an implementation detail; intent: payout queued).
	var jobID string
	for i := 0; i < 8; i++ {
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM jobs
			WHERE type = 'process_payout' AND status = 'queued' ORDER BY run_at LIMIT 1`).Scan(&jobID); err == nil {
			break
		}
		if worked, err := h.runner.RunOnce(h.ctx); err != nil || !worked {
			t.Fatalf("setup job %d: %v %v", i, worked, err)
		}
	}
	if jobID == "" {
		t.Fatal("process_payout job not created after setup jobs")
	}
	// Simulate a worker that claimed the payout job and crashed: the job is
	// running under an expired lease.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE jobs SET status = 'running', locked_by = 'worker-crashed',
		attempts = attempts + 1, fencing_token = fencing_token + 1,
		lease_expires_at = now() - interval '1 minute' WHERE id = $1`, jobID); err != nil {
		t.Fatal(err)
	}
	if n, err := h.app.Queue.ReclaimStale(h.ctx, h.db, 10); err != nil || n != 1 {
		t.Fatalf("reclaim = %d, %v", n, err)
	}
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("successful payouts = %d", n)
	}
	if calls := h.paystack.transferCallCount(); calls != 1 {
		t.Fatalf("transfer calls = %d, want 1", calls)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d", got)
	}
	h.requireLedgerBalanced()
}

// Dead-letter jobs can be inspected and requeued by an operator.
func TestDeadLetterInspectionAndRecovery(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx
	q := h.app.Queue
	if err := q.Enqueue(ctx, h.db.Pool, "phase2_test", map[string]any{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	j, err := q.Claim(ctx, h.db, "worker-x", time.Minute)
	if err != nil || j == nil {
		t.Fatal(err)
	}
	// Force the attempt cap so the next failure dead-letters the job.
	if _, err := h.db.Pool.Exec(ctx, `UPDATE jobs SET attempts = max_attempts WHERE id = $1`, j.ID); err != nil {
		t.Fatal(err)
	}
	if err := q.Fail(ctx, h.db, j.ID, "worker-x", j.FencingToken, context.DeadlineExceeded, j.MaxAttempts, j.MaxAttempts); err != nil {
		t.Fatal(err)
	}
	dead, err := q.ListDead(ctx, h.db, 10)
	if err != nil || len(dead) != 1 || dead[0].ID != j.ID {
		t.Fatalf("dead list = %v %v", dead, err)
	}
	if err := q.RequeueDead(ctx, h.db, j.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT COUNT(*) FROM jobs WHERE id = $1 AND status = 'queued' AND attempts = 0`, j.ID); n != 1 {
		t.Fatal("job was not requeued")
	}
	if n := h.count(`SELECT COUNT(*) FROM job_events WHERE job_id = $1 AND event = 'dead_letter_requeued'`, j.ID); n != 1 {
		t.Fatal("requeue was not audited")
	}
}

// Runner.Run must return after shutdown and drain in-flight work.
func TestGracefulShutdownDrainsInFlight(t *testing.T) {
	h := newHarness(t)
	started := make(chan struct{})
	finished := make(chan struct{})
	r := worker.NewRunner(h.db, h.app.Queue, 1, 10*time.Millisecond, time.Minute, time.Minute, 5*time.Second, h.app.Log)
	r.Register("phase2_slow", func(ctx context.Context, _ json.RawMessage) error {
		close(started)
		time.Sleep(300 * time.Millisecond)
		close(finished)
		return nil
	})
	if err := h.app.Queue.Enqueue(h.ctx, h.db.Pool, "phase2_slow", map[string]any{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	<-started
	cancel()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight job was not drained")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runner did not stop")
	}
	if n := h.count(`SELECT COUNT(*) FROM jobs WHERE type = 'phase2_slow' AND status = 'succeeded'`); n != 1 {
		t.Fatal("drained job was not completed")
	}
}
