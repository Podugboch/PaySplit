package tests

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Podugboch/PaySplit/migrations"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver
	"github.com/pressly/goose/v3"
)

// TestMigrationsRollbackAndReapply proves every migration has a working Down
// section and that the full schema can be rebuilt from zero on PostgreSQL.
func TestMigrationsRollbackAndReapply(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("pgx", sharedDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	goose.SetBaseFS(migrations.FS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}

	if err := goose.DownToContext(ctx, db, ".", 0); err != nil {
		t.Fatalf("migrate down: %v", err)
	}
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_tables
		WHERE schemaname = 'public' AND tablename <> 'goose_db_version'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("down migrations left %d application tables", tables)
	}

	if err := goose.UpContext(ctx, db, "."); err != nil {
		t.Fatalf("migrate up again: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_tables
		WHERE schemaname = 'public' AND tablename IN ('users','wallets','ledger_entries','payouts','jobs')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 5 {
		t.Fatalf("expected 5 core tables after re-up, got %d", tables)
	}
}
