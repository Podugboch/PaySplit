package tests

// Retained Phase 16 benchmark (reproducible):
//
//	go test ./tests/ -run TestPhase16Benchmark -v -count=1
//
// Measures risk assessment (signal snapshot + persistence), concurrent
// velocity enforcement, and end-to-end manual split overhead on the
// embedded PostgreSQL (pool=10 in harness config). Synthetic only —
// NOT production capacity evidence. No performance targets asserted.

import (
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/risk"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/google/uuid"
)

func p16pct(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(float64(len(sorted)-1) * p)
	return sorted[i]
}

func p16measure(label string, n int, fn func(i int) error) (p50, p95, p99 time.Duration, errs int, elapsed time.Duration) {
	var lat []time.Duration
	var mu sync.Mutex
	errs = 0
	start := time.Now()
	var wg sync.WaitGroup
	const workers = 10 // matches harness pool=10
	jobs := make(chan int, n)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				s := time.Now()
				if err := fn(idx); err != nil {
					mu.Lock()
					errs++
					mu.Unlock()
					continue
				}
				mu.Lock()
				lat = append(lat, time.Since(s))
				mu.Unlock()
			}
		}()
	}
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed = time.Since(start)
	sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
	return p16pct(lat, 0.50), p16pct(lat, 0.95), p16pct(lat, 0.99), errs, elapsed
}

func TestPhase16Benchmark(t *testing.T) {
	h := newHarness(t)
	_, userID, benID := p16FundedUser(t, h, "p16-bench@example.com", "p16-bench-dep", 50_000_000, 100_000)
	uid := uuid.MustParse(userID)
	ben := uuid.MustParse(benID)
	const n = 100

	// 1. Standalone observe-mode assessment (signals + persistence + audit).
	p50, p95, p99, errs, el := p16measure("assess", n, func(i int) error {
		_, err := h.app.Risk.AssessStandalone(h.ctx, risk.OpInput{
			OperationType:     risk.OpPayoutCreate,
			OperationInstance: fmt.Sprintf("bench:%d", i),
			UserID:            uid, BeneficiaryID: &ben, AmountKobo: 100_000, RequireTier2: true,
		})
		return err
	})
	t.Logf("bench assess_observe        n=%d concurrency=10 p50=%v p95=%v p99=%v errors=%d elapsed=%v throughput=%.1f/s pool=10",
		n, p50, p95, p99, errs, el, float64(n)/el.Seconds())

	// 2. Enforce velocity reservation under concurrency (budget huge:
	// all admitted; measures reservation path contention).
	p16SetPolicy(t, h, "enforce", "test-bench-velocity", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 9007199254740991},
	})
	p50, p95, p99, errs, el = p16measure("velocity", n, func(i int) error {
		_, err := h.app.Payout.ExecuteManual(h.ctx, uid, 100_000, salaryid.ManualSelection{})
		return err
	})
	t.Logf("bench execute_enforce_vel   n=%d concurrency=10 p50=%v p95=%v p99=%v errors=%d elapsed=%v pool=10 (leg failures counted in payouts table, not errors)",
		n, p50, p95, p99, errs, el)
	t.Logf("bench payouts_created_total=%d", p16PayoutCount(t, h, userID))

	// 3. Assessment GET latency (persistence read path).
	aid := uuid.New()
	var someID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_assessments WHERE user_id=$1 LIMIT 1`, userID).Scan(&someID); err == nil {
		parsed, _ := uuid.Parse(someID)
		aid = parsed
	}
	p50, p95, p99, errs, el = p16measure("get", n, func(i int) error {
		_, err := h.app.Risk.GetAssessment(h.ctx, h.db.Pool, aid)
		return err
	})
	t.Logf("bench assessment_read       n=%d concurrency=10 p50=%v p95=%v p99=%v errors=%d elapsed=%v pool=10",
		n, p50, p95, p99, errs, el)
}

// p16measureWorkers is p16measure with an explicit worker count.
func p16measureWorkers(n, workers int, fn func(i int) error) (p50, p95, p99 time.Duration, errs int, elapsed time.Duration) {
	var lat []time.Duration
	var mu sync.Mutex
	jobs := make(chan int, n)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				s := time.Now()
				if err := fn(idx); err != nil {
					mu.Lock()
					errs++
					mu.Unlock()
					continue
				}
				mu.Lock()
				lat = append(lat, time.Since(s))
				mu.Unlock()
			}
		}()
	}
	start := time.Now()
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed = time.Since(start)
	sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
	return p16pct(lat, 0.50), p16pct(lat, 0.95), p16pct(lat, 0.99), errs, elapsed
}

// Sequential baseline + submission authorization + review processing.
func TestPhase16BenchmarkSequential(t *testing.T) {
	h := newHarness(t)
	_, userID, benID := p16FundedUser(t, h, "p16-bench2@example.com", "p16-bench2-dep", 50_000_000, 100_000)
	uid := uuidMust(t, userID)
	ben := uuidMust(t, benID)
	const n = 100
	p50, p95, p99, errs, el := p16measureWorkers(n, 1, func(i int) error {
		_, err := h.app.Risk.AssessStandalone(h.ctx, risk.OpInput{
			OperationType: risk.OpPayoutCreate, OperationInstance: fmt.Sprintf("benchseq:%d", i),
			UserID: uid, BeneficiaryID: &ben, AmountKobo: 100_000, RequireTier2: true,
		})
		return err
	})
	t.Logf("bench assess_seq            n=%d concurrency=1 p50=%v p95=%v p99=%v errors=%d elapsed=%v pool=10", n, p50, p95, p99, errs, el)

	// Submission authorization: create pending payout, time ProcessPayout
	// (includes worker reassessment + fake provider call) sequentially.
	var lat []time.Duration
	subErrs := 0
	for i := 0; i < 20; i++ {
		p16ExecManual(t, h, userID, 100_000)
		var pid string
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending' ORDER BY created_at DESC LIMIT 1`, userID).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		s := time.Now()
		if err := h.app.Payout.ProcessPayout(h.ctx, uuidMust(t, pid)); err != nil {
			subErrs++
		}
		lat = append(lat, time.Since(s))
	}
	sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
	t.Logf("bench submission_seq        n=20 concurrency=1 p50=%v p95=%v p99=%v errors=%d pool=10 (includes mocked provider call)", p16pct(lat, 0.50), p16pct(lat, 0.95), p16pct(lat, 0.99), subErrs)

	// Review processing (sequential): pre-created reviewable assessments.
	reviewerID, _ := h.p14User(t, "p16-bench-reviewer@example.com", "compliance")
	var aids []string
	for i := 0; i < 30; i++ {
		var id string
		if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO risk_assessments (operation_type, operation_instance, user_id, canonical_digest, decision, effective_decision, review_status, expires_at)
			VALUES ('payout_create',$1,$2,'bench','REQUIRE_INDEPENDENT_REVIEW','REQUIRE_INDEPENDENT_REVIEW','pending',now()+interval '1 hour') RETURNING id`,
			fmt.Sprintf("bench-rev:%d", i), userID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		aids = append(aids, id)
	}
	// Each assessment needs a distinct reviewer for the unique constraint;
	// use one reviewer per assessment by rotating through pre-granted users.
	reviewers := make([]uuid.UUID, 0, 30)
	for i := 0; i < 30; i++ {
		rid, _ := h.p14User(t, fmt.Sprintf("p16-bench-rev%d@example.com", i), "compliance")
		reviewers = append(reviewers, rid)
	}
	_ = reviewerID
	start := time.Now()
	revErrs := 0
	for i, aid := range aids {
		if err := h.app.Risk.ReviewDecision(h.ctx, reviewers[i], nil, uuidMust(t, aid), "approved", "bench"); err != nil {
			revErrs++
		}
	}
	t.Logf("bench review_seq            n=30 concurrency=1 elapsed=%v errors=%d pool=10 (definer function + audit)", time.Since(start), revErrs)
}

func uuidMust(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
