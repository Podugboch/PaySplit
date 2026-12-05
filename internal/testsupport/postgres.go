// Package testsupport provides shared test infrastructure (embedded
// PostgreSQL, HTTP helpers). It is imported only by tests.
package testsupport

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
)

// StartPostgres boots a real PostgreSQL instance for integration tests. The
// binaries are cached between runs; data lives in the test's temp directory.
func StartPostgres(t testing.TB) (dsn string, db *database.DB) {
	t.Helper()
	dsn, db, stop, err := StartPostgresProcess()
	if err != nil {
		t.Fatalf("start embedded postgres: %v", err)
	}
	t.Cleanup(func() {
		db.Close()
		stop()
	})
	return dsn, db
}

// StartPostgresProcess starts PostgreSQL without a testing.TB, for TestMain.
func StartPostgresProcess() (dsn string, db *database.DB, stop func(), err error) {
	port, err := freePort()
	if err != nil {
		return "", nil, nil, err
	}
	tmp, err := os.MkdirTemp("", "paysplit-pg-*")
	if err != nil {
		return "", nil, nil, err
	}
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(filepath.Join(tmp, "runtime")).
		DataPath(filepath.Join(tmp, "data")).
		CachePath(filepath.Join(tmp, "cache")).
		Logger(io.Discard)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		os.RemoveAll(tmp)
		return "", nil, nil, err
	}
	cleanup := func() {
		_ = pg.Stop()
		_ = os.RemoveAll(tmp)
	}
	dsn = cfg.GetConnectionURL()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		cleanup()
		return "", nil, nil, fmt.Errorf("migrate test database: %w", err)
	}
	pool, err := database.Open(ctx, dsn, 10, 1)
	if err != nil {
		cleanup()
		return "", nil, nil, fmt.Errorf("open test database: %w", err)
	}
	return dsn, pool, cleanup, nil
}

// ResetDB truncates every application table while preserving the goose
// migration table.
func ResetDB(t testing.TB, db *database.DB) {
	t.Helper()
	ctx := context.Background()
	rows, err := db.Pool.Query(ctx, `SELECT tablename FROM pg_tables
		WHERE schemaname = 'public' AND tablename <> 'goose_db_version'`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatalf("scan table: %v", err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if len(tables) > 0 {
		q := "TRUNCATE "
		for i, name := range tables {
			if i > 0 {
				q += ", "
			}
			q += fmt.Sprintf("%q", name)
		}
		q += " RESTART IDENTITY CASCADE"
		if _, err := db.Pool.Exec(ctx, q); err != nil {
			t.Fatalf("truncate tables: %v", err)
		}
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}
