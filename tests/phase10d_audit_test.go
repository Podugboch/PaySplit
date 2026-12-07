package tests

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// Phase 10D audit: pagination progress of periodic reversal verification.
func TestPhase10D_ReversalPaginationProgress(t *testing.T) {
	h := newHarness(t)
	email := "audit-page@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	for i := 0; i < 12; i++ {
		ref := fmt.Sprintf("page_ref_%02d", i)
		h.sendDepositWithSender(ref, 1_000_000, email, "ACME LTD", "058", "0011223344", "Salary")
		h.recordAndConfirmDeposit(userID, ref)
	}
	h.drainJobs()
	// Provider now reports every one of these transactions reversed.
	h.paystack.mu.Lock()
	for ref := range h.paystack.transactions {
		if strings.HasPrefix(ref, "page_ref_") {
			h.paystack.transactions[ref]["status"] = "reversed"
		}
	}
	h.paystack.mu.Unlock()

	totalReversed := 0
	for pass := 0; pass < 6; pass++ {
		_, reversed, err := h.app.Payout.VerifyDepositReversals(h.ctx, 5)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if reversed > 5 {
			t.Fatalf("pass %d reversed=%d exceeds bound 5", pass, reversed)
		}
		totalReversed += reversed
		if reversed == 0 {
			break
		}
	}
	if totalReversed != 12 {
		t.Fatalf("total reversed=%d, want 12 (oldest-first progress, no starvation)", totalReversed)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE classification_status='held_reversed'`); n != 12 {
		t.Fatalf("held_reversed=%d, want 12", n)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D audit: suspension config disagreement across instances +
// DB lock contention fails closed with full recovery.
func TestPhase10D_SuspensionDisagreementAndLockFailure(t *testing.T) {
	h := newHarness(t)
	email := "audit-suspend@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})

	// Second instance sharing the same DB, with suspension ON.
	cfgB := testConfig(sharedDSN, h.paystack.server.URL, h.bytid.server.URL, h.monnify.server.URL)
	cfgB.AutoDistributionSuspended = true
	logB := slog.New(slog.NewTextHandler(io.Discard, nil))
	appB, err := app.New(h.ctx, cfgB, logB)
	if err != nil {
		t.Fatalf("build suspended instance: %v", err)
	}
	defer appB.Close()

	h.sendDepositWithSender("audit_susp_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "audit_susp_ref")
	depID := h.findDepositID(t, "audit_susp_ref")
	// Suspended instance: credits + holds, never splits.
	if err := appB.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("suspended process: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions under suspension=%d, want 0", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 50_000_000 {
		t.Fatalf("collection=%d, want 50000000 (crediting preserved)", got)
	}
	// Unsuspended instance: distributes exactly once (no double spend).
	if err := h.app.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("unsuspended process: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 1 {
		t.Fatalf("executions=%d, want 1", n)
	}

	// Lock failure: hold the provenance counter row externally; the
	// distribution must fail closed (nothing credited/split), then work.
	h.sendDepositWithSender("audit_lock_ref", 20_000_000, email, "ACME LTD", "058", "0011223344", "Salary for July")
	h.recordAndConfirmDeposit(userID, "audit_lock_ref")
	dep2 := h.findDepositID(t, "audit_lock_ref")
	collBefore := h.walletBalance(userID, "collection")
	lockTx, err := h.db.Pool.BeginTx(h.ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockTx.Exec(h.ctx, `SELECT pg_advisory_xact_lock(1)`); err != nil {
		// advisory lock is a no-op placeholder; real lock below:
		_ = err
	}
	if _, err := lockTx.Exec(h.ctx, `UPDATE user_provenance_balances SET updated_at = now() WHERE user_id = $1`, userID); err != nil {
		t.Fatalf("hold counter lock: %v", err)
	}
	ctxT, cancel := context.WithTimeout(h.ctx, 3*time.Second)
	err = h.app.Payout.ProcessSalaryDeposit(ctxT, uuid.MustParse(dep2))
	cancel()
	if err == nil {
		t.Fatalf("locked process unexpectedly succeeded")
	}
	if got := h.walletBalance(userID, "collection"); got != collBefore {
		t.Fatalf("collection changed under lock failure: %d -> %d (must roll back)", collBefore, got)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=$1`, dep2); n != 0 {
		t.Fatalf("executions for lock-blocked deposit=%d, want 0", n)
	}
	if err := lockTx.Rollback(h.ctx); err != nil {
		t.Fatalf("rollback lock tx: %v", err)
	}
	if err := h.app.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(dep2)); err != nil {
		t.Fatalf("process after lock release: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=$1`, dep2); n != 1 {
		t.Fatalf("executions after recovery=%d, want 1", n)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D audit: scheduler skip notification deduplicates per schedule+day.
func TestPhase10D_SchedulerSkipNotificationDeduped(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.AutoDistributionSuspended = true })
	email := "audit-skipnotif@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("audit_skip_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "audit_skip_ref")
	h.drainJobs()
	h.expect("POST", "/v1/schedules", map[string]any{
		"frequency": "monthly", "day_of_month": 25, "amount_kobo": 50_000_000,
	}, token, 201) //nolint:gomnd
	for run := 0; run < 2; run++ {
		if _, err := h.db.Pool.Exec(h.ctx, `UPDATE salary_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
			t.Fatal(err)
		}
		if _, err := h.app.Scheduler.RunDue(h.ctx, 10); err != nil {
			t.Fatalf("RunDue: %v", err)
		}
		h.drainJobs()
	}
	n := h.count(`SELECT COUNT(*) FROM notifications WHERE dedupe_key LIKE 'schedule_skip:%'`)
	if n != 1 {
		t.Fatalf("schedule-skip notifications=%d, want 1 deduped", n)
	}
	if c := h.count(`SELECT COUNT(*) FROM split_executions WHERE source='scheduled'`); c != 0 {
		t.Fatalf("scheduled executions=%d, want 0 under suspension", c)
	}
}

// Phase 10D audit: deficit recovery emits a deduped notice on confirmation.
func TestPhase10D_DeficitRecoveryNotification(t *testing.T) {
	h := newHarness(t)
	email := "audit-deficit@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("audit_def1_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "audit_def1_ref")
	h.drainJobs()
	dep1 := h.findDepositID(t, "audit_def1_ref")
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(dep1), 50_000_000); err != nil {
		t.Fatalf("reversal: %v", err)
	}
	if _, _, deficit := h.balancesOf(t, userID); deficit != 5_000_000 {
		t.Fatalf("deficit=%d, want 5000000", deficit)
	}
	// Next salary confirmed via HTTP: deficit covered (₦50k of ₦500k... 5M of 50M).
	h.sendDepositWithSender("audit_def2_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for July")
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='audit_def2_ref'`) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("runonce: %v", err)
		}
	}
	dep2 := h.findDepositID(t, "audit_def2_ref")
	h.expect("POST", "/v1/salary-deposits/"+dep2+"/confirm-salary", map[string]any{}, token, http.StatusOK)
	h.expect("POST", "/v1/salary-deposits/"+dep2+"/confirm-salary", map[string]any{}, token, http.StatusOK)
	if n := h.count(`SELECT COUNT(*) FROM notifications WHERE dedupe_key=$1`, "deficit_recovered:"+dep2); n != 1 {
		t.Fatalf("deficit recovery notifications=%d, want 1 deduped", n)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D audit: production config requires the sender HMAC key.
func TestPhase10D_ProductionRequiresSenderKey(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("APP_ENV", "production")
	t.Setenv("DATABASE_URL", "postgres://u:p@localhost:5432/db?sslmode=require")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("KYC_IDENTITY_HMAC_KEY", strings.Repeat("k", 40))
	t.Setenv("SALARY_SENDER_HMAC_KEY", "")
	t.Setenv("EMAIL_PROVIDER", "resend")
	t.Setenv("RESEND_API_KEY", "re_test")
	t.Setenv("BASE_URL", "https://api.example.com")
	_, err := config.Load()
	if err == nil || !strings.Contains(err.Error(), "SALARY_SENDER_HMAC_KEY") {
		t.Fatalf("Load err=%v, want SALARY_SENDER_HMAC_KEY production requirement", err)
	}
	// Previous-key format validation.
	t.Setenv("SALARY_SENDER_HMAC_KEY", strings.Repeat("s", 40))
	t.Setenv("SALARY_SENDER_HMAC_PREVIOUS_KEYS", "bogus-without-colon")
	if _, err := config.Load(); err == nil || !strings.Contains(err.Error(), "SALARY_SENDER_HMAC_PREVIOUS_KEYS") {
		t.Fatalf("Load err=%v, want previous-keys format validation", err)
	}
}

// Phase 10D audit: migration 00012 -> 00014 with seeded history
// (available + reserved balances, completed payout) — nothing destroyed,
// nothing double-counted, activation coverage exact.
func TestPhase10D_Migration12ToLatestSeededHistory(t *testing.T) {
	root := t.TempDir()
	port := freeTCPPort(t)
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(filepath.Join(root, "runtime")).
		DataPath(filepath.Join(root, "data")).
		CachePath(filepath.Join(root, "cache")).
		Logger(nil)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		t.Fatalf("start pg: %v", err)
	}
	defer func() { _ = pg.Stop() }()
	ctx := context.Background()
	dsn := "postgres://postgres:postgres@127.0.0.1:" + fmt.Sprint(port) + "/postgres?sslmode=disable"

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	subset := fstest.MapFS{}
	for _, e := range entries {
		if e.IsDir() || migrationVersionAbove(e.Name(), 12) {
			continue
		}
		data, err := fs.ReadFile(migrations.FS, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		subset[e.Name()] = &fstest.MapFile{Data: data}
	}
	if err := database.Migrate(ctx, dsn, subset); err != nil {
		t.Fatalf("migrate to v12: %v", err)
	}
	pool, err := database.Open(ctx, dsn, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var userID, benID, depID, execID, allocID string
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, first_name, last_name)
		VALUES ('hist14@example.com','x','H','A') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance)
		VALUES ($1,'collection',45000000,10000000) RETURNING user_id`, userID).Scan(&userID); err != nil {
		t.Fatalf("seed collection wallet: %v", err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance)
		VALUES ($1,'savings',5000000,0)`, userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO beneficiaries (user_id, name, bank_code, bank_name, account_number, account_name, recipient_code)
		VALUES ($1,'Mother','058','Test Bank','0123456789','MOTHER TEST','RCP_hist') RETURNING id`, userID).Scan(&benID); err != nil {
		t.Fatalf("seed beneficiary: %v", err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference, status)
		VALUES ($1,50000000,'paystack','hist14_ref','processed') RETURNING id`, userID).Scan(&depID); err != nil {
		t.Fatalf("seed deposit: %v", err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO split_executions
		(user_id, salary_deposit_id, reference, source, incoming_amount_kobo, total_allocated_kobo, remainder_kobo, status)
		VALUES ($1,$2,'split:hist14','webhook',50000000,15000000,35000000,'completed') RETURNING id::text`, userID, depID).Scan(&execID); err != nil {
		t.Fatalf("seed execution: %v", err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO split_allocations (execution_id, beneficiary_id, kind, amount_kobo, status)
		VALUES ($1,$2,'payout',10000000,'succeeded') RETURNING id::text`, execID, benID).Scan(&allocID); err != nil {
		t.Fatalf("seed allocation: %v", err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO payouts
		(user_id, execution_id, allocation_id, beneficiary_id, amount_kobo, reference, recipient_code, status)
		VALUES ($1,$2,$3,$4,10000000,'payout_hist14','RCP_hist','success')`, userID, execID, allocID, benID); err != nil {
		t.Fatalf("seed completed payout: %v", err)
	}

	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	var avail, resv int64
	if err := pool.Pool.QueryRow(ctx, `SELECT available_balance, reserved_balance FROM wallets WHERE user_id=$1 AND type='collection'`, userID).Scan(&avail, &resv); err != nil {
		t.Fatal(err)
	}
	if avail != 45_000_000 || resv != 10_000_000 {
		t.Fatalf("wallet changed: avail=%d resv=%d, want 45000000/10000000", avail, resv)
	}
	if n := func() int {
		var c int
		_ = pool.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM payouts WHERE status='success'`).Scan(&c)
		return c
	}(); n != 1 {
		t.Fatalf("completed payouts=%d, want 1 (history preserved)", n)
	}
	var unconf, ident int64
	if err := pool.Pool.QueryRow(ctx, `SELECT identified_unconsumed_kobo, unconfirmed_unconsumed_kobo
		FROM user_provenance_balances WHERE user_id=$1`, userID).Scan(&ident, &unconf); err != nil {
		t.Fatal(err)
	}
	// Backfill counts AVAILABLE only: the ₦100k reserved for the in-flight
	// payout leg is not double-counted as unconfirmed provenance.
	if ident != 0 || unconf != 45_000_000 {
		t.Fatalf("backfill ident=%d unconf=%d, want 0/45000000", ident, unconf)
	}
	// Down to 12 and back up: history survives, backfill re-applies identically.
	sqldb, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer sqldb.Close()
	goose.SetBaseFS(migrations.FS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqldb, ".", 12); err != nil {
		t.Fatalf("down to 12: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
	if err := pool.Pool.QueryRow(ctx, `SELECT unconfirmed_unconsumed_kobo FROM user_provenance_balances WHERE user_id=$1`, userID).Scan(&unconf); err != nil {
		t.Fatal(err)
	}
	if unconf != 45_000_000 {
		t.Fatalf("re-backfill unconf=%d, want 45000000", unconf)
	}
}
