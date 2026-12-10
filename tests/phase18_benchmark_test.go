package tests

// Phase 18 benchmarks (synthetic embedded PG, pool=10 — not
// production capacity): profile posting latency and monitor run
// duration.

import (
	"fmt"
	"io"
	"log/slog"
	"sort"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/integritymonitor"
	"github.com/jackc/pgx/v5"
)

func benchStats(name string, durs []time.Duration) {
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	n := len(durs)
	p := func(q float64) time.Duration {
		idx := int(q*float64(n)) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return durs[idx]
	}
	fmt.Printf("BENCH %s n=%d p50=%s p95=%s p99=%s max=%s\n", name, n,
		p(0.50).Round(time.Microsecond), p(0.95).Round(time.Microsecond), p(0.99).Round(time.Microsecond), durs[n-1].Round(time.Microsecond))
}

func TestPhase18Benchmark(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-bench@example.com")
	var walletAcct, clearingID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT la.id FROM ledger_accounts la JOIN wallets w ON w.id = la.wallet_id WHERE w.user_id=$1 AND w.type='collection'`, userID).Scan(&walletAcct); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM ledger_accounts WHERE code='ASSET:PAYSTACK_CLEARING'`).Scan(&clearingID); err != nil {
		t.Fatal(err)
	}
	// Profile posting (deposit shape) with matching projection sync.
	const n = 50
	var durs []time.Duration
	for i := 0; i < n; i++ {
		var depID string
		if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
			VALUES ($1, 100, 'paystack', $2) RETURNING id`, userID, fmt.Sprintf("p18-bench-dep-%d", i)).Scan(&depID); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		err := h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(h.ctx, `SELECT post_ledger_transaction($1,'deposit','bench',NULL,$2,$3,$4)`,
				"deposit:"+depID, []string{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{100, 100}); err != nil {
				return err
			}
			_, err := tx.Exec(h.ctx, `UPDATE wallets SET available_balance = available_balance + 100 WHERE user_id=$1 AND type='collection'`, userID)
			return err
		})
		durs = append(durs, time.Since(start))
		if err != nil {
			t.Fatalf("bench posting %d: %v", i, err)
		}
	}
	benchStats("phase18_profile_posting", durs)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mon := integritymonitor.NewService(h.db, h.app.SalaryID, "observe", log)
	durs = durs[:0]
	for i := 0; i < 20; i++ {
		start := time.Now()
		res, err := mon.RunOnce(h.ctx)
		durs = append(durs, time.Since(start))
		if err != nil {
			t.Fatalf("bench monitor %d: %v", i, err)
		}
		if res.DriftCount != 0 {
			t.Fatalf("bench monitor drift=%d want 0", res.DriftCount)
		}
	}
	benchStats("phase18_monitor_run", durs)
}

// §J: posting + monitor cost as ledger history grows. History is
// seeded with direct entry inserts under session_replication_role
// (fixture shortcut; assertions about correctness live in the
// invariant tests). Sizes are synthetic, not capacity targets.
func TestPhase18BenchmarkHistoryGrowth(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-bench-hist@example.com")
	var walletAcct, clearingID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT la.id FROM ledger_accounts la JOIN wallets w ON w.id = la.wallet_id WHERE w.user_id=$1 AND w.type='collection'`, userID).Scan(&walletAcct); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM ledger_accounts WHERE code='ASSET:PAYSTACK_CLEARING'`).Scan(&clearingID); err != nil {
		t.Fatal(err)
	}
	seed := func(txs int) {
		t.Helper()
		err := h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(h.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				return err
			}
			if _, err := tx.Exec(h.ctx, `INSERT INTO ledger_transactions (reference, kind, description)
				SELECT 'hist-' || g || '-' || $2, 'deposit', 'history seed' FROM generate_series(1, $1) g`, txs, fmt.Sprint(txs)); err != nil {
				return err
			}
			if _, err := tx.Exec(h.ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
				SELECT t.id, $1::uuid, 'debit', 100, 0, 100 FROM ledger_transactions t WHERE t.reference LIKE 'hist-%-' || $2`, clearingID, fmt.Sprint(txs)); err != nil {
				return err
			}
			if _, err := tx.Exec(h.ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
				SELECT t.id, $1::uuid, 'credit', 100, 0, 100 FROM ledger_transactions t WHERE t.reference LIKE 'hist-%-' || $2`, clearingID, fmt.Sprint(txs)); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	measure := func(label string) {
		var durs []time.Duration
		for i := 0; i < 10; i++ {
			var depID string
			if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
				VALUES ($1, 100, 'paystack', $2) RETURNING id`, userID, fmt.Sprintf("hist-%s-dep-%d", label, i)).Scan(&depID); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			err := h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
				if _, err := tx.Exec(h.ctx, `SELECT post_ledger_transaction($1,'deposit','hist bench',NULL,$2,$3,$4)`,
					"deposit:"+depID, []string{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{100, 100}); err != nil {
					return err
				}
				_, err := tx.Exec(h.ctx, `UPDATE wallets SET available_balance = available_balance + 100 WHERE user_id=$1 AND type='collection'`, userID)
				return err
			})
			durs = append(durs, time.Since(start))
			if err != nil {
				t.Fatalf("hist posting %s %d: %v", label, i, err)
			}
		}
		benchStats("phase18_hist_"+label+"_posting", durs)
	}
	// Pairs are on the clearing account; wallet account history stays
	// at the measured-posting scale, so this isolates the deferred
	// account-sum trigger over clearing history + monitor scans.
	seed(50) // 100 entries
	measure("100e")
	seed(5000) // +10,000 entries
	measure("10k")
	seed(45000) // +90,000 entries (~100k total)
	measure("100k")
}
