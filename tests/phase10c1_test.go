package tests

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"strconv"
	"testing"
	"testing/fstest"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// Phase 10C.1: migration 00013 backfill conservatism + down/up on an
// isolated database (never the shared/active one).
func TestPhase10C1MigrationBackfillAndRollback(t *testing.T) {
	root := t.TempDir()
	cachePath := filepath.Join(root, "cache")
	dataPath := filepath.Join(root, "data")
	runtimePath := filepath.Join(root, "runtime")
	port := freeTCPPort(t)
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(runtimePath).
		DataPath(dataPath).
		CachePath(pgCachePathForVersion(cachePath)).
		Logger(nil)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		t.Fatalf("start pg: %v", err)
	}
	defer func() { _ = pg.Stop() }()
	ctx := context.Background()
	dsn := "postgres://postgres:postgres@127.0.0.1:" + itoa(port) + "/postgres?sslmode=disable"

	// Migrate to v12 only (subset FS without 00013).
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
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 12 {
		t.Fatalf("version=%d err=%v, want 12", v, err)
	}

	pool, err := database.Open(ctx, dsn, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var userID string
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, first_name, last_name)
		VALUES ('c1@example.com','x','A','B') RETURNING id`).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	// Collection: ₦7.77 available + ₦1.00 reserved (payout in flight).
	// Savings: ₦5.55 untouched by backfill.
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance)
		VALUES ($1,'collection',777,100), ($1,'savings',555,0)`, userID); err != nil {
		t.Fatalf("seed wallets: %v", err)
	}
	var depID string
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO salary_deposits
		(user_id, amount_kobo, provider, provider_reference, status)
		VALUES ($1,50000000,'paystack','hist-1','processed') RETURNING id`, userID).Scan(&depID); err != nil {
		t.Fatalf("seed deposit: %v", err)
	}

	// Apply 00013.
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to v13: %v", err)
	}
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("version=%d err=%v, want 31 (..00024)", v, err)
	}
	var avail, reserved int64
	if err := pool.Pool.QueryRow(ctx, `SELECT available_balance, reserved_balance FROM wallets
		WHERE user_id=$1 AND type='collection'`, userID).Scan(&avail, &reserved); err != nil {
		t.Fatal(err)
	}
	if avail != 777 || reserved != 100 {
		t.Fatalf("balances changed by migration: available=%d reserved=%d, want 777/100", avail, reserved)
	}
	var ident, unconf, deficit int64
	if err := pool.Pool.QueryRow(ctx, `SELECT identified_unconsumed_kobo, unconfirmed_unconsumed_kobo, deficit_kobo
		FROM user_provenance_balances WHERE user_id=$1`, userID).Scan(&ident, &unconf, &deficit); err != nil {
		t.Fatalf("provenance row: %v", err)
	}
	if ident != 0 || unconf != 777 || deficit != 0 {
		t.Fatalf("backfill provenance ident=%d unconf=%d deficit=%d, want 0/777/0", ident, unconf, deficit)
	}
	var cls string
	var depIdent int64
	if err := pool.Pool.QueryRow(ctx, `SELECT classification_status, identified_kobo FROM salary_deposits WHERE id=$1`, depID).
		Scan(&cls, &depIdent); err != nil {
		t.Fatal(err)
	}
	if cls != "awaiting_confirmation" || depIdent != 0 {
		t.Fatalf("historical deposit classification=%s identified=%d, want awaiting_confirmation/0", cls, depIdent)
	}
	var srcCount int
	if err := pool.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM payroll_sources`).Scan(&srcCount); err != nil || srcCount != 0 {
		t.Fatalf("payroll_sources=%d err=%v, want 0 fabricated sources", srcCount, err)
	}

	// Down to 12: new objects gone, pre-existing data intact.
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
	var newTables int
	if err := sqldb.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_tables WHERE schemaname='public'
		AND tablename IN ('payroll_sources','user_provenance_balances','provenance_entries','deposit_classification_events')`).
		Scan(&newTables); err != nil {
		t.Fatal(err)
	}
	if newTables != 0 {
		t.Fatalf("down left %d new tables", newTables)
	}
	if err := pool.Pool.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE user_id=$1 AND type='collection'`, userID).Scan(&avail); err != nil {
		t.Fatalf("wallet after down: %v", err)
	}
	if avail != 777 {
		t.Fatalf("balance after down=%d, want 777 (data preserved)", avail)
	}

	// Up again: backfill re-applies identically.
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate to v13: %v", err)
	}
	if err := pool.Pool.QueryRow(ctx, `SELECT unconfirmed_unconsumed_kobo FROM user_provenance_balances WHERE user_id=$1`, userID).Scan(&unconf); err != nil {
		t.Fatal(err)
	}
	if unconf != 777 {
		t.Fatalf("re-backfill unconfirmed=%d, want 777", unconf)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

// migrationVersionAbove reports whether a migration filename's numeric
// prefix exceeds threshold (used to build v12-only subset filesystems).
func migrationVersionAbove(name string, threshold int) bool {
	if len(name) < 5 {
		return false
	}
	n, err := strconv.Atoi(name[:5])
	return err == nil && n > threshold
}
