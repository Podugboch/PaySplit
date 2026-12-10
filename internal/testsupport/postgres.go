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
	home, _ := os.UserHomeDir()
	cacheDir := filepath.Join(home, "work/.pgbin/cache")
	if _, err := os.Stat(filepath.Join(cacheDir, "embedded-postgres-binaries-linux-amd64-18.3.0.txz")); err != nil {
		cacheDir = filepath.Join(tmp, "cache")
	}
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)). // #nosec G115 -- freePort returns a kernel-assigned TCP port (<=65535)
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(filepath.Join(tmp, "runtime")).
		DataPath(filepath.Join(tmp, "data")).
		CachePath(cacheDir).
		Logger(io.Discard)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		_ = os.RemoveAll(tmp)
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
// migration table and the audit chain head (Phase 13: the chain head row
// is seeded state, not test data — truncating it would orphan the chain).
// Role/permission catalogues are reseeded from the corrected 00019 matrix
// so a shared process DB migrated before a seed fix behaves like a fresh
// install (audit_events are truncated; the chain restarts from GENESIS).
func ResetDB(t testing.TB, db *database.DB) {
	t.Helper()
	ctx := context.Background()
	// Test-only cleanup: audit_events is append-only by trigger; disable
	// it around the truncate-equivalent delete and reset the chain head.
	// (Production code paths never do this; roles tests exercise it.)
	_, _ = db.Pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_immutable`)
	if _, err := db.Pool.Exec(ctx, `DELETE FROM audit_events`); err != nil {
		t.Fatalf("reset audit events: %v", err)
	}
	_, _ = db.Pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_immutable`)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO audit_chain_head (id, last_seq, last_hash) VALUES (true, 0, 'GENESIS')
		ON CONFLICT (id) DO UPDATE SET last_seq = 0, last_hash = 'GENESIS', updated_at = now()`); err != nil {
		t.Fatalf("reset audit chain head: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `DELETE FROM role_permissions`); err == nil {
		_, _ = db.Pool.Exec(ctx, `INSERT INTO role_permissions (role_id, permission_id)
			SELECT r.id, p.id FROM roles r JOIN permissions p ON TRUE
			WHERE ((r.name = 'customer' AND p.name IN ('account:read:self','account:write:self','wallet:read:self','beneficiary:write:self','kyc:submit:self','split:execute:self','payout:execute:self','payout:retry:propose','salary:confirm:self'))
			   OR (r.name = 'support' AND p.name IN ('ops:read','audit:read'))
			   OR (r.name = 'compliance' AND p.name IN ('kyc:review','discrepancies:read','ledger:reconcile:read','salary:read','audit:read','ops:read','risk:review','risk:policy:read'))
			   OR (r.name = 'finance_ops' AND p.name IN ('ops:read','ledger:reconcile:read','jobs:read','jobs:requeue','webhooks:read','webhooks:replay','discrepancies:read','discrepancies:resolve','providers:read','routing:read','routing:funding:record','routing:funding:propose','routing:funding:decide','jobs:requeue:propose','jobs:requeue:decide','webhooks:replay:propose','webhooks:replay:decide','discrepancies:resolve:propose','discrepancies:resolve:decide','payout:retry:decide','salary:read','alerts:read','alerts:resolve','audit:read','risk:policy:read'))
			   OR (r.name = 'security_admin' AND p.name IN ('ops:read','providers:read','routing:read','routing:verify','routing:control','salary:suspend','salary:resume','salary:resume:propose','salary:resume:decide','routing:control:propose','routing:control:decide','routing:verify:propose','routing:verify:decide','roles:assign:propose','roles:assign:decide','alerts:read','roles:assign','audit:read','audit:verify','risk:review','risk:policy:read','risk:policy:propose','risk:policy:decide'))
			   OR (r.name = 'auditor' AND p.name IN ('ops:read','ledger:reconcile:read','jobs:read','webhooks:read','discrepancies:read','providers:read','routing:read','salary:read','alerts:read','kyc:review','audit:read','audit:verify'))
			   OR (r.name = 'emergency_admin' AND p.name IN ('ops:read','salary:suspend','audit:read')))
			ON CONFLICT DO NOTHING`)
	}
	resetDBTruncate(t, db)
	// Phase 16: TRUNCATE CASCADE via users FKs wipes risk_policies;
	// restore the canonical dev-observe seed (migration 00026) exactly.
	_, _ = db.Pool.Exec(ctx, `ALTER TABLE risk_policy_rules DISABLE TRIGGER risk_policy_rules_immutable`)
	_, _ = db.Pool.Exec(ctx, `DELETE FROM risk_policy_rules`)
	_, _ = db.Pool.Exec(ctx, `ALTER TABLE risk_policy_rules ENABLE TRIGGER risk_policy_rules_immutable`)
	_, _ = db.Pool.Exec(ctx, `DELETE FROM risk_policies`)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO risk_policies (version, name, mode, active) VALUES (1, 'dev-observe-v1', 'observe', true)`); err != nil {
		t.Fatalf("reset risk seed: %v", err)
	}
	seedRules := []string{
		`INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params) SELECT id, 'velocity_user_amount', 'user_total', 'gt', 0, 9007199254740991, 86400, 'HOLD', 0, '{"synthetic_dev_fixture":true}' FROM risk_policies WHERE name='dev-observe-v1'`,
		`INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params) SELECT id, 'velocity_user_count', 'user_total', 'gt', 9007199254740991, 0, 86400, 'HOLD', 0, '{"synthetic_dev_fixture":true}' FROM risk_policies WHERE name='dev-observe-v1'`,
		`INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params) SELECT id, 'new_beneficiary_cooling', '', 'lt', 0, 0, 0, 'HOLD', 0, '{"synthetic_dev_fixture":true,"stepup_satisfies_cooling":false}' FROM risk_policies WHERE name='dev-observe-v1'`,
		`INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params) SELECT id, 'destination_change_cooling', '', 'lt', 0, 0, 0, 'HOLD', 0, '{"synthetic_dev_fixture":true,"stepup_satisfies_cooling":false}' FROM risk_policies WHERE name='dev-observe-v1'`,
		`INSERT INTO risk_policy_rules (policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params) SELECT id, 'recent_recovery_stepup', '', 'gt', 0, 0, 604800, 'REQUIRE_STEP_UP', 0, '{"synthetic_dev_fixture":true}' FROM risk_policies WHERE name='dev-observe-v1'`,
	}
	for _, q := range seedRules {
		if _, err := db.Pool.Exec(ctx, q); err != nil {
			t.Fatalf("reset risk seed rules: %v", err)
		}
	}
	// Phase 20 fixture: truncate empties recovery_state; restore the
	// cleared epoch-0 singleton so ordinary test flows start unquarantined.
	// (Tests for quarantine itself re-quarantine explicitly.)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO recovery_state (id, epoch, quarantined, backup_digest)
		VALUES (true, 0, false, '') ON CONFLICT (id) DO UPDATE SET epoch = 0, quarantined = false, backup_digest = ''`); err != nil {
		t.Fatalf("reset recovery state: %v", err)
	}
}

func resetDBTruncate(t testing.TB, db *database.DB) {
	t.Helper()
	ctx := context.Background()
	rows, err := db.Pool.Query(ctx, `SELECT tablename FROM pg_tables
		WHERE schemaname = 'public' AND tablename NOT IN ('goose_db_version', 'audit_chain_head', 'roles', 'permissions', 'role_permissions', 'approval_policies', 'risk_policies', 'risk_policy_rules')`)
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
