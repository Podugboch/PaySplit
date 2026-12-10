package rbac

import (
	"context"
	"strings"
	"testing"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func seedUser(t *testing.T, db *database.DB, email, role string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.Pool.QueryRow(context.Background(),
		`INSERT INTO users (email, password_hash, role) VALUES ($1,'x',$2) RETURNING id`, email, role).Scan(&id); err != nil {
		t.Fatalf("seed user %s: %v", email, err)
	}
	return id
}

func TestRBACDefaultDenyAndLegacyFallback(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	repo := NewRepository()

	plain := seedUser(t, db, "plain@example.com", "user")
	set, err := repo.PermissionsFor(ctx, db.Pool, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !Has(set, PermWalletReadSelf) {
		t.Fatal("legacy user should keep customer self permissions")
	}
	if Has(set, PermJobsRequeue) || Has(set, PermRolesAssign) {
		t.Fatal("legacy user gained privileged permissions")
	}
	if err := Require(set, PermJobsRequeue); err == nil {
		t.Fatal("default-deny violated for unassigned permission")
	}
	if err := Require(set, "bogus:permission"); err == nil {
		t.Fatal("unknown permission string must deny")
	}

	legacyAdmin := seedUser(t, db, "legacy-admin@example.com", "admin")
	aset, err := repo.PermissionsFor(ctx, db.Pool, legacyAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if !Has(aset, PermOpsRead) || !Has(aset, PermSalarySuspend) {
		t.Fatal("legacy admin narrow set missing expected reads/suspend")
	}
	// Transition policy: legacy admins retain their pre-RBAC operational
	// permissions (reads/requeue/replay/resolve/verify) EXCEPT
	// roles:assign and emergency:elevate, which are never inherited.
	for _, p := range []string{PermJobsRequeue, PermWebhooksReplay, PermDiscrepanciesResolve, PermRoutingVerify, PermSalaryResume} {
		if !Has(aset, p) {
			t.Fatalf("legacy fallback missing operational permission %s", p)
		}
	}
	for _, p := range []string{PermRolesAssign, PermEmergencyElevate} {
		if Has(aset, p) {
			t.Fatalf("legacy fallback over-grants %s", p)
		}
	}
}

func TestRBACAssignmentPolicy(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	repo := NewRepository()

	granter := seedUser(t, db, "sec@example.com", "user")
	target := seedUser(t, db, "target@example.com", "user")
	stranger := seedUser(t, db, "stranger@example.com", "user")

	assign := func(g, u uuid.UUID, role string) error {
		return db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return repo.Assign(ctx, tx, g, u, role, "acceptance test assignment", nil)
		})
	}
	// Stranger has no roles:assign, must fail.
	if err := assign(stranger, target, RoleSupport); err == nil {
		t.Fatal("unauthorized assignment succeeded")
	}
	// Bootstrap the granter as security_admin directly (migrator-style),
	// bypassing API policy intentionally for fixtures. granted_by must be
	// a *different* user row (DB CHECK user_id <> granted_by).
	bootstrapper := seedUser(t, db, "bootstrapper@example.com", "user")
	if _, err := db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason)
		SELECT $1, id, $2, 'test bootstrap fixture' FROM roles WHERE name = 'security_admin'`, granter, bootstrapper); err != nil {
		t.Fatal(err)
	}
	// Self-promotion blocked.
	if err := assign(granter, granter, RoleFinanceOps); err == nil {
		t.Fatal("self-promotion succeeded")
	}
	// emergency_admin is non-delegable.
	if err := assign(granter, target, RoleEmergencyAdmin); err == nil {
		t.Fatal("non-delegable role assigned via API path")
	}
	// Subset rule: security_admin lacks finance_ops permissions, so
	// granting finance_ops must fail حتى as security_admin.
	if err := assign(granter, target, RoleFinanceOps); err == nil {
		t.Fatal("subset-rule violation: granted permissions granter does not hold")
	}
	// Granting a role whose permissions are a subset of security_admin
	// (support = ops:read + audit:read, both held) succeeds.
	if err := assign(granter, target, RoleSupport); err != nil {
		t.Fatalf("subset-valid assignment failed: %v", err)
	}
	set, err := repo.PermissionsFor(ctx, db.Pool, target)
	if err != nil {
		t.Fatal(err)
	}
	if !Has(set, PermOpsRead) || Has(set, PermWalletReadSelf) {
		t.Fatalf("post-assignment fallback leaked legacy perms: %v", set)
	}
	// Revoke restores default-deny (has assignment rows history? rows are
	// deleted, so legacy fallback would return — assert revoke works and
	// support perms are gone; document that fallback re-engages only
	// because rows were deleted rather than expired).
	if err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return repo.Revoke(ctx, tx, granter, target, RoleSupport)
	}); err != nil {
		t.Fatal(err)
	}
	set2, _ := repo.PermissionsFor(ctx, db.Pool, target)
	if Has(set2, PermOpsRead) {
		t.Fatal("revoked permission still effective")
	}
	// Short reason rejected by DB CHECK.
	if _, err := db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason)
		SELECT $1, id, $2, 'x' FROM roles WHERE name = 'support'`, target, granter); err == nil {
		t.Fatal("short-reason assignment accepted by DB")
	}
	// Self-grant DB CHECK.
	if _, err := db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason)
		SELECT $1, id, $1, 'self grant attempt' FROM roles WHERE name = 'support'`, target); err == nil {
		t.Fatal("self-grant accepted by DB CHECK")
	}
}

func TestAuditChainIntegrity(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	actor := seedUser(t, db, "actor@example.com", "user")

	appendOne := func(action string) {
		err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return AppendAudit(ctx, tx, AuditEvent{
				ActorID: &actor, ActorType: "user", Action: action, Outcome: AuditSuccess,
				Permission: PermWalletReadSelf, TargetType: "wallet", TargetID: "w1",
				Metadata: map[string]any{"status": "ok", "token": "MUST_BE_DROPPED", "password": "MUST_BE_DROPPED"},
			})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	appendOne("test.one")
	appendOne("test.two")
	appendOne("test.three")

	ok, bad, err := VerifyChain(ctx, db.Pool)
	if err != nil || !ok {
		t.Fatalf("chain verify: ok=%v bad=%d err=%v", ok, bad, err)
	}
	// Redaction: secret metadata dropped before hashing/storage.
	var meta string
	if err := db.Pool.QueryRow(ctx, `SELECT metadata::text FROM audit_events WHERE seq = 1`).Scan(&meta); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(meta, "MUST_BE_DROPPED") {
		t.Fatalf("audit metadata leaked secret: %s", meta)
	}
	// Tamper detection: rewrite history as owner (trigger must block app path;
	// owner can disable — simulate by updating via a fresh owner connection
	// after dropping trigger in test fixture is NOT done; instead verify the
	// immutable trigger blocks UPDATE).
	if _, err := db.Pool.Exec(ctx, `UPDATE audit_events SET action = 'forged' WHERE seq = 2`); err == nil {
		t.Fatal("audit UPDATE permitted (immutability trigger missing)")
	}
	if _, err := db.Pool.Exec(ctx, `DELETE FROM audit_events WHERE seq = 2`); err == nil {
		t.Fatal("audit DELETE permitted")
	}
	// Forced corruption below the trigger (owner disables it) must be
	// detected by VerifyChain.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE audit_events SET action = 'forged' WHERE seq = $1`, int64(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	ok, bad, err = VerifyChain(ctx, db.Pool)
	if ok || bad != 2 || err == nil {
		t.Fatalf("tamper undetected: ok=%v bad=%d err=%v", ok, bad, err)
	}
}
