package tests

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Retained Phase 14 benchmark (reproducible):
//
//	go test ./tests/ -run TestPhase14Benchmark -v
//
// Measures intent create/decide, concurrent approvals, execution claim,
// approval-aware posting overhead context (function path via service),
// audit append throughput. PG 18.3 embedded, pool 10 (harness default).
func p14pct(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(p*float64(len(sorted)-1))]
}

func TestPhase14Benchmark(t *testing.T) {
	h := newHarness(t)
	makerID, _ := h.p14User(t, "bench14-maker@example.com", rbac.RoleSecurityAdmin)
	checkerID, _ := h.p14User(t, "bench14-checker@example.com", rbac.RoleSecurityAdmin)
	svc := approvals.NewService(h.db)
	ctx := context.Background()

	measure := func(label string, workers, per int, fn func(i int) error) {
		var mu sync.Mutex
		var lat []time.Duration
		var errs int
		start := time.Now()
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(base int) {
				defer wg.Done()
				for i := 0; i < per; i++ {
					s := time.Now()
					err := fn(base*per + i)
					d := time.Since(s)
					mu.Lock()
					lat = append(lat, d)
					if err != nil {
						errs++
					}
					mu.Unlock()
				}
			}(w)
		}
		wg.Wait()
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		el := time.Since(start)
		fmt.Printf("BENCH14 %s n=%d errs=%d elapsed=%v rps=%.1f p50=%v p95=%v p99=%v\n",
			label, len(lat), errs, el.Round(time.Millisecond), float64(len(lat))/el.Seconds(),
			p14pct(lat, .5).Round(time.Microsecond), p14pct(lat, .95).Round(time.Microsecond), p14pct(lat, .99).Round(time.Microsecond))
	}

	intentIDs := make([]uuid.UUID, 0, 200)
	measure("intent_create", 1, 200, func(i int) error {
		it, err := svc.CreateIntent(ctx, makerID, approvals.CreateInput{
			OperationType: "salary.resume", TargetType: "provider", TargetID: "global",
			Params: map[string]any{"generation": int64(0), "seq": i}, Reason: "bench",
			IdempotencyKey: fmt.Sprintf("bench14-%d", i),
		})
		if err != nil {
			return err
		}
		intentIDs = append(intentIDs, it.ID)
		return nil
	})
	measure("approval_decide", 1, len(intentIDs), func(i int) error {
		return svc.Decide(ctx, checkerID, intentIDs[i], true, "bench ok", nil, "", "127.0.0.1")
	})
	measure("execution_claim", 1, len(intentIDs), func(i int) error {
		_, err := svc.ClaimExecution(ctx, intentIDs[i])
		return err
	})
	// Concurrent approval contention (distinct intents per worker).
	var concIDs []uuid.UUID
	{
		idx := 0
		for w := 0; w < 10; w++ {
			for i := 0; i < 5; i++ {
				it, err := svc.CreateIntent(ctx, makerID, approvals.CreateInput{
					OperationType: "salary.resume", TargetType: "provider", TargetID: "global",
					Params: map[string]any{"generation": int64(0), "seq": 1000 + idx}, Reason: "bench conc",
					IdempotencyKey: fmt.Sprintf("bench14c-%d", idx),
				})
				if err != nil {
					t.Fatal(err)
				}
				concIDs = append(concIDs, it.ID)
				idx++
			}
		}
	}
	measure("approval_conc10", 10, 5, func(i int) error {
		return svc.Decide(ctx, checkerID, concIDs[i], true, "conc ok", nil, "", "127.0.0.1")
	})

	// Audit append throughput under the chain head lock.
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				_ = h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
					return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
						ActorID: &makerID, ActorType: "admin", Action: "bench.append",
						Outcome: rbac.AuditSuccess, Metadata: map[string]any{"count": n},
					})
				})
			}
		}(w)
	}
	wg.Wait()
	fmt.Printf("BENCH14 audit_append n=200 elapsed=%v writes_per_s=%.1f\n",
		time.Since(start).Round(time.Millisecond), 200/time.Since(start).Seconds())
	vs := time.Now()
	ok, _, err := rbac.VerifyChain(ctx, h.db.Pool)
	fmt.Printf("BENCH14 verify_chain ok=%v err=%v elapsed=%v\n", ok, err, time.Since(vs).Round(time.Millisecond))
	_ = strings.Contains
}
