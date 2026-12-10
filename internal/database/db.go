// Package database owns the PostgreSQL connection pool, transaction helpers
// and schema migrations.
package database

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
)

// ErrNotFound is returned when a queried row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a unique or exclusion constraint is violated.
var ErrConflict = errors.New("conflict")

// Querier is implemented by both *pgxpool.Pool and pgx.Tx, letting repository
// methods participate in an existing transaction.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// DB wraps the pgx connection pool.
type DB struct {
	Pool *pgxpool.Pool
}

// WrapPool wraps an existing pool (used where a component owns its pool
// but callers need a *DB for transactional helpers).
func WrapPool(pool *pgxpool.Pool) *DB { return &DB{Pool: pool} }

// Open creates and verifies a connection pool.
func Open(ctx context.Context, url string, maxConns, minConns int32, statementTimeout ...time.Duration) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = maxConns
	cfg.MinConns = minConns
	cfg.MaxConnLifetime = time.Hour
	cfg.MaxConnIdleTime = 15 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	stmtTimeout := 30 * time.Second
	if len(statementTimeout) > 0 && statementTimeout[0] > 0 {
		stmtTimeout = statementTimeout[0]
	}
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = fmt.Sprintf("%d", stmtTimeout.Milliseconds())

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &DB{Pool: pool}, nil
}

// Close releases all pooled connections.
func (db *DB) Close() {
	if db != nil && db.Pool != nil {
		db.Pool.Close()
	}
}

// Ping verifies the database is reachable.
func (db *DB) Ping(ctx context.Context) error { return db.Pool.Ping(ctx) }

// WithTx runs fn inside a transaction, committing when fn returns nil and
// rolling back otherwise. Panics roll back and re-panic.
func (db *DB) WithTx(ctx context.Context, opts pgx.TxOptions, fn func(tx pgx.Tx) error) error {
	tx, err := db.Pool.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.Background())
			panic(p)
		}
	}()
	if err := fn(tx); err != nil {
		rbErr := tx.Rollback(context.Background())
		if rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			return fmt.Errorf("%w (rollback failed: %v)", err, rbErr)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

// MapError converts driver errors into package-level sentinel errors.
func MapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return ErrConflict
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: referenced record", ErrConflict)
		case "40001", "40P01": // serialization_failure, deadlock_detected
			return fmt.Errorf("%w: retryable transaction error", ErrConflict)
		}
	}
	return err
}

// IsRetryable reports whether an error is a transient transaction conflict.
func IsRetryable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "40001" || pgErr.Code == "40P01" || pgErr.Code == "55P03"
	}
	return false
}

// Migrate applies all pending goose migrations from source. A PostgreSQL
// advisory lock serializes concurrent runners (e.g. API and worker starting
// together in Docker Compose).
func Migrate(ctx context.Context, databaseURL string, source fs.FS) error {
	db, err := sqlOpen(databaseURL)
	if err != nil {
		return err
	}
	defer db.Close()

	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Close()
	const migrationLockKey = int64(0x50415953504C4954) // "PAYSPLIT"
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLockKey)
	}()

	goose.SetBaseFS(source)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("set goose dialect: %w", err)
	}
	if err := goose.UpContext(ctx, db, "."); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	return nil
}

// MigrationVersion returns the currently applied goose version (used by ops
// tooling and readiness checks).
func MigrationVersion(ctx context.Context, databaseURL string, source fs.FS) (int64, error) {
	db, err := sqlOpen(databaseURL)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	goose.SetBaseFS(source)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		return 0, err
	}
	version, err := goose.GetDBVersionContext(ctx, db)
	if err != nil {
		return 0, fmt.Errorf("read migration version: %w", err)
	}
	return version, nil
}

// RetryOperation runs fn until it succeeds, fails non-retryably, the
// attempt budget is exhausted, or ctx is done. Retries apply ONLY to
// transient transaction conflicts (serialization failure / deadlock /
// lock timeout) — callers must ensure fn is safe to re-run (whole
// transaction rollback semantics; never wrap ambiguous external calls).
func RetryOperation(ctx context.Context, maxAttempts int, fn func() error) error {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err = fn(); err == nil {
			return nil
		}
		if !isRetryableTxError(err) || attempt == maxAttempts-1 {
			return err
		}
		backoff := time.Duration(25<<attempt) * time.Millisecond
		backoff += time.Duration(jitterInt(20)) * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
	return err
}

// jitterInt returns a crypto/rand int in [0,n) for retry jitter
// (Phase 19: gosec G404 — jitter is not security-critical, but the
// crypto source removes the weak-random finding class entirely).
func jitterInt(n int64) int64 {
	if n <= 1 {
		return 0
	}
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(b[:]) % uint64(n)) // #nosec G115 -- modulo result is < n (int64-bounded) by construction
}

func isRetryableTxError(err error) bool {
	if IsRetryable(err) {
		return true
	}
	return errors.Is(err, ErrConflict) && strings.Contains(err.Error(), "retryable")
}

// RetryTx runs fn in a transaction, retrying the WHOLE transaction on
// serialization/deadlock conflicts (the failed attempt was rolled back, so
// re-running is safe). maxAttempts bounds the total tries.
func (db *DB) RetryTx(ctx context.Context, opts pgx.TxOptions, maxAttempts int, fn func(tx pgx.Tx) error) error {
	return RetryOperation(ctx, maxAttempts, func() error {
		return db.WithTx(ctx, opts, fn)
	})
}
