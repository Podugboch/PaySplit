package tests

import (
	"context"
	"net/url"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Conditional-approval verification (B): function-only RBAC assignment
// boundary on a disposable database with real restricted connections.
func TestPhase13FunctionOnlyRBACBoundary(t *testing.T) {
	binDir := pgClientBinDir(t)
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	script := filepath.Join("..", "scripts", "postgres_roles.sql")
	psql := "psql"
	if binDir != "" {
		psql = filepath.Join(binDir, "psql")
	}
	apply := exec.Command(psql, dsn,
		"-v", "app_password=app-test-secret", "-v", "worker_password=worker-test-secret",
		"-v", "readonly_password=readonly-test-secret", "-v", "migrator_password=migrator-test-secret",
		"-v", "ON_ERROR_STOP=1", "-q", "-f", script)
	apply.Env = pgClientEnv(binDir)
	if out, err := apply.CombinedOutput(); err != nil {
		t.Fatalf("apply roles: %v\n%s", err, out)
	}
	// Cutover step (disposable DB only): revoke direct user_roles DML.
	if _, err := db.Pool.Exec(ctx, `REVOKE INSERT, UPDATE, DELETE ON user_roles FROM paysplit_app, paysplit_worker`); err != nil {
		t.Fatal(err)
	}
	connectAs := func(user, pass string) *pgxpool.Pool {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(user, pass)
		pool, err := pgxpool.New(ctx, u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	appPool := connectAs("paysplit_app", "app-test-secret")

	mkUser := func(email string) uuid.UUID {
		var id uuid.UUID
		if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ($1,'x') RETURNING id`, email).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	granter := mkUser("fn-granter@example.com")
	target := mkUser("fn-target@example.com")
	// Grant granter security_admin directly (owner fixture).
	var secRole uuid.UUID
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM roles WHERE name='security_admin'`).Scan(&secRole); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason) VALUES ($1,$2,$1,'fixture bootstrap')`, granter, secRole); err != nil {
		// DB CHECK forbids self-grant; use a distinct bootstrapper.
		boot := mkUser("fn-boot@example.com")
		if _, err := db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason) VALUES ($1,$2,$3,'fixture bootstrap')`, granter, secRole, boot); err != nil {
			t.Fatal(err)
		}
	}
	// Direct INSERT as app role must now fail.
	if _, err := appPool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason)
		SELECT $1, id, $2, 'direct sql attempt' FROM roles WHERE name='support'`, target, granter); err == nil {
		t.Fatal("direct user_roles INSERT permitted after revocation")
	}
	// Legitimate assignment through the controlled function succeeds.
	if _, err := appPool.Exec(ctx, `SELECT rbac_assign_role($1,$2,'support','function boundary legitimate assignment','admin',NULL,'req-1','127.0.0.1')`, granter, target); err != nil {
		t.Fatalf("function assignment failed: %v", err)
	}
	var cnt int
	if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_roles WHERE user_id=$1`, target).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("assignments=%d err=%v, want 1", cnt, err)
	}
	// Marker written by the function.
	var marked int
	if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM rbac_migrated_users WHERE user_id=$1`, target).Scan(&marked); err != nil || marked != 1 {
		t.Fatalf("migration marker=%d err=%v, want 1", marked, err)
	}
	// Forged granter (target passes itself as granter) rejected in-function.
	if _, err := appPool.Exec(ctx, `SELECT rbac_assign_role($1,$1,'support','forged self grant','admin',NULL,'','127.0.0.1')`, target); err == nil {
		t.Fatal("forged self-grant accepted by function")
	}
	// Granter without roles:assign rejected.
	stranger := mkUser("fn-stranger@example.com")
	if _, err := appPool.Exec(ctx, `SELECT rbac_assign_role($1,$2,'support','unauthorized grant','admin',NULL,'','127.0.0.1')`, stranger, target); err == nil {
		t.Fatal("unauthorized granter accepted by function")
	}
	// Subset violation: security_admin cannot grant finance_ops.
	if _, err := appPool.Exec(ctx, `SELECT rbac_assign_role($1,$2,'finance_ops','subset violation attempt','admin',NULL,'','127.0.0.1')`, granter, target); err == nil {
		t.Fatal("subset-violating grant accepted by function")
	}
	// Direct UPDATE/DELETE on user_roles also denied for app role.
	if _, err := appPool.Exec(ctx, `DELETE FROM user_roles WHERE user_id=$1`, target); err == nil {
		t.Fatal("direct user_roles DELETE permitted")
	}
	if _, err := appPool.Exec(ctx, `UPDATE user_roles SET expires_at = now() - interval '1 day' WHERE user_id=$1`, target); err == nil {
		t.Fatal("direct user_roles UPDATE permitted")
	}
}
