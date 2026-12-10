package tests

import (
	"net/http"
	"testing"

	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Phase 13 (Security 2.0): granular RBAC + protected audit. Synthetic
// users only; isolated embedded PostgreSQL.

// p14ApproveFor creates an intent as makerToken and approves it with a
// distinct checker identity (Phase 14 dual-gated legacy test flows).
func (h *harness) p14ApproveFor(t *testing.T, makerToken, op, target, idem string) string {
	t.Helper()
	intentID := h.p14CreateIntent(t, makerToken, op, target, idem)
	// Checker: a second security_admin/finance identity (idempotent helper).
	var checkerID uuid.UUID
	if n := h.count(`SELECT COUNT(*) FROM users WHERE email='p14-checker-helper@example.com'`); n == 0 {
		h.register("p14-checker-helper@example.com")
	}
	checkerID = h.phase11UserID(t, "p14-checker-helper@example.com")
	h.p13Grant(t, checkerID, rbac.RoleSecurityAdmin)
	h.p13Grant(t, checkerID, rbac.RoleFinanceOps)
	ct, _ := h.login("p14-checker-helper@example.com")
	h.expect("POST", "/v1/approvals/intents/"+intentID+"/approve", map[string]any{"reason": "second pair of eyes"}, ct, http.StatusOK)
	return intentID
}

func (h *harness) p13Grant(t *testing.T, userID uuid.UUID, roleName string) {
	t.Helper()
	// Migrator-style direct assignment for fixtures (granted_by = a
	// distinct bootstrap user to satisfy the DB CHECK).
	var boot uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM users WHERE email='p13-bootstrap@example.com'`).Scan(&boot); err != nil {
		if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO users (email, password_hash, first_name, last_name) VALUES ('p13-bootstrap@example.com','x','Boot','Strap') RETURNING id`).Scan(&boot); err != nil {
			t.Fatalf("bootstrap user: %v", err)
		}
	}
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason)
		SELECT $1, id, $2, 'phase13 acceptance fixture' FROM roles WHERE name = $3
		ON CONFLICT (user_id, role_id) DO NOTHING`, userID, boot, roleName); err != nil {
		t.Fatalf("grant %s: %v", roleName, err)
	}
}

func TestPhase13PermissionMatrixDefaults(t *testing.T) {
	h := newHarness(t)
	email := "p13-matrix@example.com"
	access, _ := h.registerAndLoginTokens(t, email)
	uid := h.phase11UserID(t, email)

	// Customer (legacy fallback): self surfaces work, admin surfaces deny.
	h.expect("GET", "/v1/users/me", nil, access, http.StatusOK)
	h.expect("GET", "/v1/wallets", nil, access, http.StatusOK)
	for _, route := range []string{"/v1/admin/health", "/v1/admin/ledger/reconciliation", "/v1/admin/jobs", "/v1/admin/webhooks", "/v1/admin/discrepancies", "/v1/admin/providers", "/v1/admin/routing/status", "/v1/admin/salary-identification/status", "/v1/admin/alerts"} {
		h.expect("GET", route, nil, access, http.StatusForbidden)
	}

	// security_admin assignment: security surfaces open, money queues stay shut.
	h.p13Grant(t, uid, rbac.RoleSecurityAdmin)
	// Assignments take effect without re-login (fresh per-request resolution),
	// BUT the P11 session still validates (assignments don't bump version).
	h.expect("GET", "/v1/admin/health", nil, access, http.StatusOK)
	h.expect("GET", "/v1/admin/routing/status", nil, access, http.StatusOK)
	h.expect("GET", "/v1/admin/jobs", nil, access, http.StatusForbidden)

	// finance_ops assignment additionally opens queue reads.
	h.p13Grant(t, uid, rbac.RoleFinanceOps)
	h.expect("GET", "/v1/admin/jobs", nil, access, http.StatusOK)
}

func TestPhase13AssignmentAPIAndEscalation(t *testing.T) {
	h := newHarness(t)
	adminEmail, targetEmail := "p13-secadmin@example.com", "p13-target@example.com"
	h.register(adminEmail)
	h.register(targetEmail)
	adminID := h.phase11UserID(t, adminEmail)
	targetID := h.phase11UserID(t, targetEmail)
	h.p13Grant(t, adminID, rbac.RoleSecurityAdmin)
	// security_admin's own permissions include roles:assign but NOT
	// finance_ops' full set, so subset rule blocks finance_ops grants;
	// support (subset) succeeds.
	adminAccess, _ := h.login(adminEmail)

	// Self-promotion via API blocked (privileged-role intent gate fires
	// first with 403; the self-assignment guard also applies beneath it).
	h.expect("POST", "/v1/admin/rbac/assignments",
		map[string]any{"user_id": adminID.String(), "role": rbac.RoleFinanceOps, "reason": "escalation attempt"}, adminAccess, http.StatusForbidden)
	// Emergency admin non-delegable.
	h.expect("POST", "/v1/admin/rbac/assignments",
		map[string]any{"user_id": targetID.String(), "role": rbac.RoleEmergencyAdmin, "reason": "trying break glass"}, adminAccess, http.StatusBadRequest)
	// Subset violation (finance_ops) blocked.
	h.expect("POST", "/v1/admin/rbac/assignments",
		map[string]any{"user_id": targetID.String(), "role": rbac.RoleFinanceOps, "reason": "needs finance ops"}, adminAccess, http.StatusForbidden)
	// Valid subset grant (support) succeeds.
	h.expect("POST", "/v1/admin/rbac/assignments",
		map[string]any{"user_id": targetID.String(), "role": rbac.RoleSupport, "reason": "support coverage"}, adminAccess, http.StatusCreated)

	// Target now has support permissions (ops:read) but NOT customer
	// self permissions (assignments-mode: no legacy fallback).
	targetAccess, _ := h.login(targetEmail)
	h.expect("GET", "/v1/admin/health", nil, targetAccess, http.StatusOK)
	h.expect("GET", "/v1/users/me", nil, targetAccess, http.StatusOK) // authenticated self route remains (no permission middleware) — documented
	// Revoke restores the narrow legacy fallback for a plain user.
	h.expect("DELETE", "/v1/admin/rbac/assignments",
		map[string]any{"user_id": targetID.String(), "role": rbac.RoleSupport}, adminAccess, http.StatusNoContent)
	h.expect("GET", "/v1/admin/health", nil, targetAccess, http.StatusForbidden)
}

func TestPhase13SuspensionDirectionSplit(t *testing.T) {
	h := newHarness(t)
	email := "p13-suspend@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	h.p13Grant(t, uid, rbac.RoleSecurityAdmin)
	access, _ := h.login(email)

	// security_admin holds salary:suspend AND salary:resume (seeded).
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": true, "reason": "acceptance"}, access, http.StatusOK)
	resumeIntent := h.p14ApproveFor(t, access, "salary.resume", "global", "p13-resume-1")
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": false, "reason": "acceptance done", "approval_intent_id": resumeIntent}, access, http.StatusOK)

	// Atomic audit evidence exists for both directions.
	var cnt int
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COUNT(*) FROM audit_events WHERE action='salary.suspension.set'`).Scan(&cnt); err != nil || cnt != 2 {
		t.Fatalf("suspension audit events=%d err=%v, want 2", cnt, err)
	}
	ok, _, err := rbac.VerifyChain(h.ctx, h.db.Pool)
	if err != nil || !ok {
		t.Fatalf("audit chain after suspension ops: ok=%v err=%v", ok, err)
	}
}

func TestPhase13AuditRollbackOnFailure(t *testing.T) {
	h := newHarness(t)
	email := "p13-auditrb@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	h.p13Grant(t, uid, rbac.RoleSecurityAdmin)
	access, _ := h.login(email)

	// Break the audit path: rename the events table away as owner so
	// AppendAudit fails inside the suspension tx → mutation must roll back.
	if _, err := h.db.Pool.Exec(h.ctx, `ALTER TABLE audit_events RENAME TO audit_events_hidden`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = h.db.Pool.Exec(h.ctx, `ALTER TABLE audit_events_hidden RENAME TO audit_events`)
	})
	code := h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": true, "reason": "should roll back"}, access, http.StatusInternalServerError)
	_ = code
	// Suspension state lives in system_controls (see salaryid controls).
	var v string
	found := h.db.Pool.QueryRow(h.ctx, `SELECT suspended::text FROM system_controls WHERE key='auto_distribution_suspended'`).Scan(&v) == nil
	if found && v == "true" {
		t.Fatal("suspension committed despite audit failure (rollback violated)")
	}
	// (Table rename restored by Cleanup.)
}

func TestPhase13PostingBoundary(t *testing.T) {
	h := newHarness(t)
	// Phase 18: legitimate postings must match the deposit profile
	// (real deposit row, clearing debit, collection-wallet credit).
	_, _, uid := h.registerAndLogin("p13-boundary@example.com")
	var depID, clearingID, walletAcct uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
		VALUES ($1, 500, 'paystack', 'p13-boundary-dep') RETURNING id`, uid).Scan(&depID); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM ledger_accounts WHERE code='ASSET:PAYSTACK_CLEARING'`).Scan(&clearingID); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT la.id FROM ledger_accounts la JOIN wallets w ON w.id = la.wallet_id
		WHERE w.user_id = $1 AND w.type = 'collection'`, uid).Scan(&walletAcct); err != nil {
		t.Fatal(err)
	}
	var clearingStart int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT balance FROM ledger_accounts WHERE id=$1`, clearingID).Scan(&clearingStart); err != nil {
		t.Fatal(err)
	}
	a, b := clearingID, walletAcct
	// Legitimate posting through the controlled function.
	ref := "deposit:" + depID.String()
	var txID uuid.UUID
	err := h.db.Pool.QueryRow(h.ctx,
		`SELECT post_ledger_transaction($1,'deposit','boundary probe',NULL,$2,$3,$4)`,
		ref, []uuid.UUID{a, b}, []string{"debit", "credit"}, []int64{500, 500}).Scan(&txID)
	if err != nil {
		t.Fatalf("controlled posting failed: %v", err)
	}
	var bal int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT balance FROM ledger_accounts WHERE id=$1`, a).Scan(&bal); err != nil || bal != clearingStart+500 {
		t.Fatalf("clearing balance=%d err=%v, want %d", bal, err, clearingStart+500)
	}
	// Unbalanced through function rejected.
	err = h.db.Pool.QueryRow(h.ctx,
		`SELECT post_ledger_transaction($1,'deposit','bad',NULL,$2,$3,$4)`,
		"p13-bad-"+uuid.NewString(), []uuid.UUID{a, b}, []string{"debit", "credit"}, []int64{500, 499}).Scan(&txID)
	if err == nil {
		t.Fatal("unbalanced function posting accepted")
	}
	// Duplicate reference rejected (idempotency at DB).
	err = h.db.Pool.QueryRow(h.ctx,
		`SELECT post_ledger_transaction($1,'deposit','dup',NULL,$2,$3,$4)`,
		ref, []uuid.UUID{a, b}, []string{"debit", "credit"}, []int64{500, 500}).Scan(&txID)
	if err == nil {
		t.Fatal("duplicate reference posting accepted")
	}
	// Reversal compensation through the function.
	revRef := "p13-rev-" + uuid.NewString()
	err = h.db.Pool.QueryRow(h.ctx,
		`SELECT post_ledger_transaction($1,'deposit.reversal','undo', $2, $3, $4, $5)`,
		revRef, txID, []uuid.UUID{a, b}, []string{"credit", "debit"}, []int64{500, 500}).Scan(&txID)
	if err != nil {
		t.Fatalf("reversal posting failed: %v", err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT balance FROM ledger_accounts WHERE id=$1`, a).Scan(&bal); err != nil || bal != clearingStart {
		t.Fatalf("post-reversal balance=%d err=%v, want %d", bal, err, clearingStart)
	}
}

func TestPhase13ConcurrentAuditChain(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx
	done := make(chan error, 8)
	for w := 0; w < 8; w++ {
		go func(n int) {
			done <- h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
				return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
					ActorType: "system", Action: "test.concurrent", Outcome: rbac.AuditSuccess,
					Metadata: map[string]any{"count": n},
				})
			})
		}(w)
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent audit append: %v", err)
		}
	}
	ok, bad, err := rbac.VerifyChain(ctx, h.db.Pool)
	if err != nil || !ok {
		t.Fatalf("chain after concurrent appends: ok=%v bad=%d err=%v", ok, bad, err)
	}
	var n int
	if err := h.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&n); err != nil || n < 8 {
		t.Fatalf("audit events=%d err=%v", n, err)
	}
}
