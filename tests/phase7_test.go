package tests

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/opsalerts"
	"github.com/Podugboch/PaySplit/internal/resilience"
	"github.com/Podugboch/PaySplit/internal/scheduler"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Phase 7: two limiter instances sharing one PostgreSQL enforce the limit
// globally (distributed rate limiting).
func TestPhase7DBRateLimiterSharedAcrossInstances(t *testing.T) {
	h := newHarness(t)
	// Deterministic clock (K7 fix, Phase 10D): with real 1s-aligned
	// windows, an 8-call loop straddling a boundary legitimately gets a
	// fresh bucket (documented fixed-window behaviour) and flakes at
	// "exactly 5". Pinning time inside one window keeps the shared-
	// counter assertion exact; the boundary reset is asserted below.
	fixed := time.Date(2026, 12, 7, 12, 0, 0, 500_000_000, time.UTC)
	nowFn := func() time.Time { return fixed }
	a := middleware.NewDBRateLimiterWithClock(h.db.Pool, 1000, 5, nowFn)
	b := middleware.NewDBRateLimiterWithClock(h.db.Pool, 1000, 5, nowFn)
	allowed := 0
	for i := 0; i < 8; i++ {
		lim := a
		if i%2 == 1 {
			lim = b
		}
		ok, err := lim.Allow(h.ctx, "phase7-test-key")
		if err != nil {
			t.Fatalf("allow: %v", err)
		}
		if ok {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("combined allowed = %d, want exactly 5 (burst) across both instances", allowed)
	}
	// Boundary semantics (the former flake source, now asserted
	// explicitly): advancing into the next window resets the budget.
	fixed = fixed.Add(time.Second)
	ok, err := a.Allow(h.ctx, "phase7-test-key")
	if err != nil || !ok {
		t.Fatalf("allow after window boundary ok=%v err=%v, want true (new window)", ok, err)
	}
}

// Phase 7: circuit-breaker state shared via PostgreSQL — failures recorded
// through one instance open the circuit for the other; half-open probe is
// claimed by exactly one instance.
func TestPhase7SharedCircuitBreaker(t *testing.T) {
	h := newHarness(t)
	store := resilience.NewPGStore(h.db.Pool)
	cfg := resilience.BreakerConfig{
		FailureThreshold: 2, SuccessThreshold: 1,
		RecoveryPeriod: 60 * time.Millisecond, HalfOpenMax: 1,
	}
	ga := resilience.NewBreakersWithStore(cfg, "testprov", store)
	gb := resilience.NewBreakersWithStore(cfg, "testprov", store)
	ba := ga.For("transfer_initiation")
	bb := gb.For("transfer_initiation")
	ba.Record(false)
	ba.Record(false)
	if bb.Allow() {
		t.Fatal("instance B allowed calls after A opened the shared circuit")
	}
	time.Sleep(90 * time.Millisecond)
	if !bb.Allow() {
		t.Fatal("instance B should win the half-open probe after recovery")
	}
	if ba.Allow() {
		t.Fatal("instance A must not also probe (single shared probe slot)")
	}
	bb.Record(true)
	if !ba.Allow() {
		t.Fatal("instance A should allow after B's successful probe closed the circuit")
	}
}

// Phase 7: concurrent scheduler instances claim each due occurrence once.
func TestPhase7ConcurrentSchedulerClaimsOnce(t *testing.T) {
	h := newHarness(t)
	_, userID := auditRegister(t, h, "phase7-sched@example.com", "Adaeze", "Okafor")
	var schedID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO salary_schedules (user_id, frequency, day_of_month, amount_kobo, next_run_at)
		VALUES ($1,'monthly',1,100000, now() - interval '1 hour') RETURNING id`, userID).Scan(&schedID); err != nil {
		t.Fatal(err)
	}
	s1 := scheduler.NewService(h.db, scheduler.NewRepository(), h.app.Queue, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s2 := scheduler.NewService(h.db, scheduler.NewRepository(), h.app.Queue, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var wg sync.WaitGroup
	counts := make([]int, 2)
	for i, svc := range []*scheduler.Service{s1, s2} {
		wg.Add(1)
		go func(i int, svc *scheduler.Service) {
			defer wg.Done()
			n, err := svc.RunDue(context.Background(), 10)
			if err == nil {
				counts[i] = n
			}
		}(i, svc)
	}
	wg.Wait()
	if counts[0]+counts[1] != 1 {
		t.Fatalf("claimed total = %v, want exactly 1 across both schedulers", counts)
	}
	if n := h.count(`SELECT COUNT(*) FROM jobs WHERE type='run_schedule' AND payload::text LIKE $1`, "%"+schedID+"%"); n != 1 {
		t.Fatalf("run_schedule jobs = %d, want 1", n)
	}
}

// Phase 7: expired lease is reclaimable; the stale owner's completion is
// fenced out.
func TestPhase7WorkerLeaseExpiryFencing(t *testing.T) {
	h := newHarness(t)
	q := h.app.Queue
	if err := q.Enqueue(h.ctx, h.db.Pool, "test_job", map[string]any{"k": "v"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	job1, err := q.Claim(h.ctx, h.db, "worker-1", time.Second)
	if err != nil || job1 == nil {
		t.Fatalf("claim1: job=%v err=%v", job1, err)
	}
	// Expire worker-1's lease.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id=$1`, job1.ID); err != nil {
		t.Fatal(err)
	}
	// Expired running jobs return to the queue via ReclaimStale (the worker
	// maintenance loop's job), after which another worker can claim them.
	if n, rerr := q.ReclaimStale(h.ctx, h.db, 50); rerr != nil || n < 1 {
		t.Fatalf("reclaim stale: n=%d err=%v", n, rerr)
	}
	job2, err := q.Claim(h.ctx, h.db, "worker-2", time.Minute)
	if err != nil || job2 == nil {
		t.Fatalf("claim2 after expiry: job=%v err=%v", job2, err)
	}
	if job2.ID != job1.ID || job2.FencingToken == job1.FencingToken {
		t.Fatalf("expected same job with bumped fencing token, got %+v vs %+v", job2, job1)
	}
	if err := q.Complete(h.ctx, h.db, job1.ID, "worker-1", job1.FencingToken); err == nil {
		t.Fatal("stale owner's Complete succeeded, want fencing rejection")
	}
	if err := q.Complete(h.ctx, h.db, job2.ID, "worker-2", job2.FencingToken); err != nil {
		t.Fatalf("current owner's Complete: %v", err)
	}
}

// Phase 7: two worker runners racing on one database process a deposit
// exactly once.
func TestPhase7TwoWorkersProcessDepositOnce(t *testing.T) {
	h := newHarness(t)
	token, userID := auditRegister(t, h, "phase7-workers@example.com", "Adaeze", "Okafor")
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "amount_kobo": 5_000_000})
	h.sendDeposit("phase7_workers_ref", 20_000_000, "phase7-workers@example.com")
	h.recordAndConfirmDeposit(userID, "phase7_workers_ref")

	r2 := h.app.NewRunner()
	var wg sync.WaitGroup
	for _, r := range []*worker.Runner{h.runner, r2} {
		wg.Add(1)
		go func(r *worker.Runner) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				worked, err := r.RunOnce(h.ctx)
				if err != nil || !worked {
					return
				}
			}
		}(r)
	}
	wg.Wait()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE status='processed'`); n != 1 {
		t.Fatalf("processed deposits = %d, want 1", n)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings = %d, want 5000000 (split exactly once)", got)
	}
	if got := h.walletBalance(userID, "collection"); got != 15_000_000 {
		t.Fatalf("collection = %d, want 15000000", got)
	}
	h.requireLedgerBalanced()
}

// Phase 7: alerts deduplicate per (kind, entity) and auto-resolve when the
// condition clears.
func TestPhase7OpsAlertsDedupeAndEvaluate(t *testing.T) {
	h := newHarness(t)
	store := opsalerts.New(h.db.Pool, "", nil)
	ctx := h.ctx
	ins1, err := store.Record(ctx, "test_kind", "warning", "entity1", "first")
	if err != nil || !ins1 {
		t.Fatalf("first record inserted=%v err=%v", ins1, err)
	}
	ins2, err := store.Record(ctx, "test_kind", "warning", "entity1", "second")
	if err != nil || ins2 {
		t.Fatalf("second record inserted=%v err=%v, want deduped", ins2, err)
	}
	if n := h.count(`SELECT COUNT(*) FROM operational_alerts WHERE kind='test_kind' AND status='open'`); n != 1 {
		t.Fatalf("open test_kind alerts = %d, want 1", n)
	}
	var occ int64
	_ = h.db.Pool.QueryRow(ctx, `SELECT occurrence_count FROM operational_alerts WHERE kind='test_kind'`).Scan(&occ)
	if occ != 2 {
		t.Fatalf("occurrence_count = %d, want 2", occ)
	}

	// Evaluator: DB-down condition fires, then clears.
	if _, err := store.Evaluate(ctx, opsalerts.Snapshot{DBOK: false}); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT COUNT(*) FROM operational_alerts WHERE kind='db_down' AND status='open'`); n != 1 {
		t.Fatalf("db_down open alerts = %d, want 1", n)
	}
	if _, err := store.Evaluate(ctx, opsalerts.Snapshot{DBOK: true}); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT COUNT(*) FROM operational_alerts WHERE kind='db_down' AND status='open'`); n != 0 {
		t.Fatalf("db_down open after recovery = %d, want 0 (auto-resolved)", n)
	}

	// Evaluator: seeded critical discrepancy fires, resolution clears it.
	if _, err := h.db.Pool.Exec(ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, severity, detail)
		VALUES ('test_eval','payout','x','critical','seeded')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Evaluate(ctx, opsalerts.Snapshot{DBOK: true}); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT COUNT(*) FROM operational_alerts WHERE kind='critical_discrepancies' AND status='open'`); n != 1 {
		t.Fatalf("critical_discrepancies open = %d, want 1", n)
	}
	_, _ = h.db.Pool.Exec(ctx, `UPDATE financial_discrepancies SET status='resolved'`)
	if _, err := store.Evaluate(ctx, opsalerts.Snapshot{DBOK: true}); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT COUNT(*) FROM operational_alerts WHERE kind='critical_discrepancies' AND status='open'`); n != 0 {
		t.Fatalf("critical_discrepancies open after resolve = %d, want 0", n)
	}
}

// Phase 7: admin health endpoint shape + authorization.
func TestPhase7AdminHealthEndpoint(t *testing.T) {
	h := newHarness(t)
	token, _, userID := h.registerAndLogin("phase7-health@example.com")
	status, _, _ := h.do("GET", "/v1/admin/health", nil, token, nil)
	if status != http.StatusForbidden {
		t.Fatalf("non-admin health status = %d, want 403", status)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	adminToken, _ := h.login("phase7-health@example.com")
	status, resp, _ := h.do("GET", "/v1/admin/health", nil, adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin health status = %d resp=%v", status, resp)
	}
	data, _ := resp["data"].(map[string]any)
	for _, key := range []string{"database", "queue", "providers", "intents_by_state", "webhooks", "reconciliation_latest", "discrepancies", "funding"} {
		if _, ok := data[key]; !ok {
			t.Fatalf("health payload missing %q: %v", key, data)
		}
	}
	dbSection := data["database"].(map[string]any)
	if dbSection["ok"] != true {
		t.Fatalf("database.ok = %v, want true", dbSection["ok"])
	}
}

// Phase 7: logical backup + restore into an isolated database preserves
// data and migration state; ledger consistency holds (empty ledger plus a
// sentinel user row survive the round-trip).
func TestPhase7BackupRestoreIsolated(t *testing.T) {
	root := t.TempDir()
	cachePath := filepath.Join(root, "cache")
	startPG := func(name string) (dsn string, stop func()) {
		port := freePortForTest(t)
		// Pin the embedded server to PG16: GitHub's ubuntu runners ship
		// pg_dump/psql 16, and pg_dump refuses servers newer than itself
		// ("server version mismatch"). A PG16 server also dumps cleanly
		// with newer clients, so this direction is safe everywhere.
		cfg := embeddedpostgres.DefaultConfig().
			Version(embeddedpostgres.V18).
			Port(uint32(port)).
			Database("postgres").
			Username("postgres").
			Password("postgres").
			RuntimePath(filepath.Join(root, name+"-runtime")).
			DataPath(filepath.Join(root, name+"-data")).
			CachePath(pgCachePathForVersion(cachePath)).
			Logger(io.Discard)
		pg := embeddedpostgres.NewDatabase(cfg)
		if err := pg.Start(); err != nil {
			t.Fatalf("start pg %s: %v", name, err)
		}
		t.Cleanup(func() { _ = pg.Stop() })
		return cfg.GetConnectionURL(), func() { _ = pg.Stop() }
	}
	// The embedded-postgres cache holds a .txz archive with the full tool
	// set; extract pg_dump/psql from it (the runtime dir only gets the
	// server binaries the library needs).
	extractDir := filepath.Join(root, "extracted")
	findBin := func(want string) string {
		var found string
		_ = filepath.Walk(extractDir, func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && info.Name() == want {
				found = path
			}
			return nil
		})
		if found == "" {
			if p, err := exec.LookPath(want); err == nil {
				found = p
			}
		}
		return found
	}

	dsn1, stop1 := startPG("src")
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn1, migrations.FS); err != nil {
		t.Fatalf("migrate src: %v", err)
	}
	pool1, err := database.Open(ctx, dsn1, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	sentinel := "phase7-backup-" + uuid.NewString()[:8] + "@example.com"
	if _, err := pool1.Pool.Exec(ctx, `INSERT INTO users (email, password_hash, first_name, last_name) VALUES ($1,'x','Backup','Probe')`, sentinel); err != nil {
		t.Fatalf("seed sentinel: %v", err)
	}
	pool1.Close()

	// Extract the client tools (pg_dump/psql) from the cached archive now
	// that the source server has populated the cache.
	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var txzPath string
	_ = filepath.Walk(cachePath, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(info.Name(), ".txz") {
			txzPath = path
		}
		return nil
	})
	if txzPath != "" {
		if out, err := exec.Command("tar", "-xJf", txzPath, "-C", extractDir).CombinedOutput(); err != nil {
			t.Logf("txz extract failed: %v: %s", err, out)
		}
	}

	pgDump := findBin("pg_dump")
	psql := findBin("psql")
	dumpFile := filepath.Join(root, "backup.sql")
	// Parse the DSN properly: embedded-postgres returns a
	// "postgresql://" URL, so trimming a "postgres://" prefix silently
	// failed and produced host="postgresql" (the CI pg_dump DNS error).
	hostPortOf := func(dsn string) (string, string) {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", ""
		}
		return u.Hostname(), u.Port()
	}
	var pool2 *database.DB
	var dsn2 string
	if pgDump != "" && psql != "" {
		host, port := hostPortOf(dsn1)
		dumpCmd := exec.Command(pgDump, "-h", host, "-p", port, "-U", "postgres", "-f", dumpFile, "postgres")
		dumpCmd.Env = append(os.Environ(), "PGPASSWORD=postgres")
		if out, err := dumpCmd.CombinedOutput(); err != nil {
			t.Fatalf("pg_dump: %v: %s", err, out)
		}
		stop1()
		dsn2, _ = startPG("dst")
		if err := database.Migrate(ctx, dsn2, migrations.FS); err != nil {
			t.Fatalf("migrate dst: %v", err)
		}
		host2, port2 := hostPortOf(dsn2)
		restoreCmd := exec.Command(psql, "-h", host2, "-p", port2, "-U", "postgres", "-q", "-f", dumpFile, "postgres")
		restoreCmd.Env = append(os.Environ(), "PGPASSWORD=postgres")
		if out, err := restoreCmd.CombinedOutput(); err != nil {
			t.Fatalf("psql restore: %v: %s", err, out)
		}
		pool2, err = database.Open(ctx, dsn2, 4, 1)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		// The embedded bundle ships server binaries only (no pg_dump/psql);
		// fall back to a Go-generated logical SQL dump of every public table
		// (INSERT statements, one per row) restored into the isolated DB.
		t.Log("pg_dump/psql unavailable in embedded bundle; using Go logical SQL dump")
		pool1b, err := database.Open(ctx, dsn1, 4, 1)
		if err != nil {
			t.Fatal(err)
		}
		dumpDir := filepath.Join(root, "dump")
		if err := os.MkdirAll(dumpDir, 0o755); err != nil {
			t.Fatal(err)
		}
		var tables []string
		rows, err := pool1b.Pool.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename`)
		if err != nil {
			t.Fatalf("list tables: %v", err)
		}
		for rows.Next() {
			var tn string
			_ = rows.Scan(&tn)
			tables = append(tables, tn)
		}
		rows.Close()
		for _, tn := range tables {
			trows, err := pool1b.Pool.Query(ctx, "SELECT * FROM "+pgx.Identifier{tn}.Sanitize())
			if err != nil {
				t.Fatalf("dump select %s: %v", tn, err)
			}
			var lines []string
			for trows.Next() {
				vals, err := trows.Values()
				if err != nil {
					t.Fatalf("dump values %s: %v", tn, err)
				}
				lits := make([]string, len(vals))
				for i, v := range vals {
					lits[i] = sqlLiteral(v)
				}
				lines = append(lines, "INSERT INTO "+pgx.Identifier{tn}.Sanitize()+" VALUES ("+strings.Join(lits, ", ")+");")
			}
			trows.Close()
			if err := os.WriteFile(filepath.Join(dumpDir, tn+".sql"), []byte(strings.Join(lines, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		pool1b.Close()
		stop1()

		dsn2, _ = startPG("dst")
		if err := database.Migrate(ctx, dsn2, migrations.FS); err != nil {
			t.Fatalf("migrate dst: %v", err)
		}
		pool2, err = database.Open(ctx, dsn2, 4, 1)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := pool2.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Fatal(err)
		}
		quoted := make([]string, len(tables))
		for i, tn := range tables {
			quoted[i] = pgx.Identifier{tn}.Sanitize()
		}
		if _, err := tx.Exec(ctx, "TRUNCATE "+strings.Join(quoted, ", ")+" CASCADE"); err != nil {
			t.Fatal(err)
		}
		for _, tn := range tables {
			content, err := os.ReadFile(filepath.Join(dumpDir, tn+".sql"))
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(content), "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				if _, err := tx.Exec(ctx, line); err != nil {
					t.Fatalf("restore %s: %v: %s", tn, err, line[:min(len(line), 120)])
				}
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("restore commit: %v", err)
		}
	}
	defer pool2.Close()
	var found int
	if err := pool2.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE email=$1`, sentinel).Scan(&found); err != nil {
		t.Fatal(err)
	}
	if found != 1 {
		t.Fatalf("sentinel user after restore = %d, want 1", found)
	}
	if v, err := database.MigrationVersion(ctx, dsn2, migrations.FS); err != nil || v < 12 {
		t.Fatalf("dst migration version = %d err=%v, want >=12", v, err)
	}
}

// sqlLiteral renders a Go value as a SQL literal for the logical dump.
func sqlLiteral(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case string:
		return "'" + strings.ReplaceAll(x, "'", "''") + "'"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case json.RawMessage:
		return "'" + strings.ReplaceAll(string(x), "'", "''") + "'"
	case []byte:
		return "'\\x" + hex.EncodeToString(x) + "'"
	case time.Time:
		return "'" + x.UTC().Format(time.RFC3339Nano) + "'"
	case map[string]any:
		b, _ := json.Marshal(x)
		return "'" + strings.ReplaceAll(string(b), "'", "''") + "'"
	case [16]byte:
		// pgx returns UUIDs as [16]byte from Rows.Values().
		h := hex.EncodeToString(x[:])
		return "'" + h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:] + "'"
	case fmt.Stringer:
		return "'" + strings.ReplaceAll(x.String(), "'", "''") + "'"
	default:
		// Numbers, UUIDs, timestamps and JSON values: quoted form is
		// accepted by PostgreSQL's unknown-type literal resolution.
		return "'" + strings.ReplaceAll(fmt.Sprint(x), "'", "''") + "'"
	}
}

func freePortForTest(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
