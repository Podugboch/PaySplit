package tests

// Phase 18 checkpoint conditions A (policy activation serialization)
// and B (restricted-role least privilege probes).

import (
	"context"
	"errors"
	"net/url"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/risk"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// helpers: draft policy + EXECUTED activation intent rows.
func seedDraftPolicy(t *testing.T, h *harness, mode, name string) uuid.UUID {
	t.Helper()
	var ver int
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COALESCE(MAX(version),0)+1 FROM risk_policies`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO risk_policies (version,name,mode,active) VALUES ($1,$2,$3,false) RETURNING id`, ver, name, mode).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func seedActivationIntent(t *testing.T, h *harness, maker, policyID uuid.UUID, suffix string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO approval_intents
		(operation_type, policy_version, maker_id, target_type, target_id, intent_hash, idempotency_key, state, expires_at, consumed_at)
		VALUES ('risk.policy.activate', 1, $1, 'risk_policy', $2, $3, $4, 'EXECUTED', now()+interval '1 hour', now())
		RETURNING id`, maker, policyID.String(), "hash-"+suffix, "idem-"+suffix).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A.1/A.2/A.3/A.6/A.7: activation serializes against in-flight
// assessments via the transaction-scoped advisory lock; activation
// failure rolls back; concurrent activations serialize to one active.
func TestPhase18CheckpointPolicyActivationSerialization(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "observe", "test-ck-a-v1", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	_, _, makerStr := h.registerAndLogin("p18-ck-maker@example.com")
	_, _, execStr := h.registerAndLogin("p18-ck-exec@example.com")
	maker := uuid.MustParse(makerStr)
	executor := uuid.MustParse(execStr)

	draftV2 := seedDraftPolicy(t, h, "enforce", "test-ck-a-v2")
	intentV2 := seedActivationIntent(t, h, maker, draftV2, "v2")

	// Assessment-side shared lock held (simulates in-flight assessment tx).
	txA, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer txA.Rollback(h.ctx)
	if _, err := txA.Exec(h.ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('risk_policy:active', 0))`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := h.db.Pool.Exec(h.ctx, `SELECT activate_risk_policy($1,$2,$3)`, draftV2, intentV2, executor)
		done <- err
	}()
	p16AssertBlocks(t, done)
	if err := txA.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if err := p16Await(t, done); err != nil {
		t.Fatalf("activation after shared release: %v", err)
	}
	var activeID uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_policies WHERE active`).Scan(&activeID); err != nil || activeID != draftV2 {
		t.Fatalf("active policy=%v err=%v want v2", activeID, err)
	}

	// Activation failure (maker==executor) rolls back: target stays inactive.
	draftV3 := seedDraftPolicy(t, h, "observe", "test-ck-a-v3")
	intentV3 := seedActivationIntent(t, h, maker, draftV3, "v3")
	if _, err := h.db.Pool.Exec(h.ctx, `SELECT activate_risk_policy($1,$2,$3)`, draftV3, intentV3, maker); err == nil {
		t.Fatal("self-activation accepted")
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_policies WHERE active`).Scan(&activeID); err != nil || activeID != draftV2 {
		t.Fatalf("failed activation changed active policy: %v err=%v", activeID, err)
	}

	// Concurrent activations of two drafts serialize; exactly one active.
	draftV4 := seedDraftPolicy(t, h, "observe", "test-ck-a-v4")
	intentV4 := seedActivationIntent(t, h, maker, draftV4, "v4")
	draftV5 := seedDraftPolicy(t, h, "observe", "test-ck-a-v5")
	intentV5 := seedActivationIntent(t, h, maker, draftV5, "v5")
	var wgErrs = make(chan error, 2)
	go func() {
		_, e := h.db.Pool.Exec(h.ctx, `SELECT activate_risk_policy($1,$2,$3)`, draftV4, intentV4, executor)
		wgErrs <- e
	}()
	go func() {
		_, e := h.db.Pool.Exec(h.ctx, `SELECT activate_risk_policy($1,$2,$3)`, draftV5, intentV5, executor)
		wgErrs <- e
	}()
	for i := 0; i < 2; i++ {
		if err := <-wgErrs; err != nil {
			t.Fatalf("concurrent activation: %v", err)
		}
	}
	var activeCount int
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COUNT(*) FROM risk_policies WHERE active`).Scan(&activeCount); err != nil || activeCount != 1 {
		t.Fatalf("active policies=%d want exactly 1", activeCount)
	}

	// Missing active policy: assessment fails closed.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET active=false WHERE active`); err != nil {
		t.Fatal(err)
	}
	res, err := h.app.Risk.AssessStandalone(h.ctx, risk.OpInput{
		OperationType: risk.OpPayoutCreate, OperationInstance: "ck-nopolicy-op", UserID: maker,
	})
	if err != nil {
		// Erroring closed is also acceptable fail-closed behaviour.
		return
	}
	if res == nil || res.Allowed() {
		t.Fatal("assessment without active policy allowed (must fail closed)")
	}
}

// A.4/A.5: restrictive policy committed after creation but before
// submission authorization blocks submission (0 provider calls,
// reservation released, no evidence burn beyond the failed payout).
func TestPhase18CheckpointPolicyChangeBeforeSubmission(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "observe", "test-ck-b-v1", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	_, userID, _ := p16FundedUser(t, h, "p18-ck-b@example.com", "p18-ck-b-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	var pid string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	// Restrictive policy activates before submission.
	p16SetPolicy(t, h, "enforce", "test-ck-b-v2", []p16Rule{{ID: "velocity_user_amount", Kobo: 1}})
	before := h.paystack.transferCallCount()
	if err := h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid)); err != nil {
		t.Logf("blocked submission returned: %v (status asserted below)", err)
	}
	if s := p16PayoutStatus(t, h, pid); s != "failed" {
		t.Fatalf("status=%s want failed (reassessment blocked under new policy)", s)
	}
	if d := h.paystack.transferCallCount() - before; d != 0 {
		t.Fatalf("provider calls=%d want 0 (blocked before HTTP)", d)
	}
	if got := h.walletBalance(userID, "collection"); got != 2_000_000 {
		t.Fatalf("collection=%d want 2000000 (reservation released on fail-closed path)", got)
	}
	h.requireLedgerBalanced()
}

// B: worker-role least-privilege probes (actual paysplit_worker).
func TestPhase18CheckpointWorkerRoleProbes(t *testing.T) {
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
	if _, err := db.Pool.Exec(ctx, `REVOKE INSERT ON ledger_transactions, ledger_entries FROM paysplit_app, paysplit_worker`); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("paysplit_worker", "worker-test-secret")
	wpool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer wpool.Close()

	// Seed minimal rows as owner.
	var uid uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ('p18ckw@example.com','x') RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	var benID uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO beneficiaries (user_id, name, bank_code, bank_name, account_number, account_name)
		VALUES ($1,'M','058','Test Bank','0123456789','M') RETURNING id`, uid).Scan(&benID); err != nil {
		t.Fatal(err)
	}
	jobID := uuid.New()
	if _, err := db.Pool.Exec(ctx, `INSERT INTO jobs (id, type, payload, status, locked_by, fencing_token, run_at)
		VALUES ($1,'process_payout','{}'::jsonb,'running','worker-a',5,now())`, jobID); err != nil {
		t.Fatal(err)
	}

	// Policy modification/activation bypass attempts denied.
	if _, err := wpool.Exec(ctx, `UPDATE risk_policies SET mode='observe' WHERE active`); err == nil {
		t.Fatal("worker direct policy UPDATE accepted")
	}
	if _, err := wpool.Exec(ctx, `INSERT INTO risk_policies (version,name,mode) VALUES (999,'x','observe')`); err == nil {
		t.Fatal("worker direct policy INSERT accepted")
	}
	// Beneficiary destination mutation denied.
	if _, err := wpool.Exec(ctx, `UPDATE beneficiaries SET account_number='9999999999' WHERE id=$1`, benID); err == nil {
		t.Fatal("worker beneficiary mutation accepted")
	}
	// Fencing-token regression denied by monotonic trigger (worker HAS
	// generic UPDATE on jobs for queue ops, but regression is blocked).
	if _, err := wpool.Exec(ctx, `UPDATE jobs SET fencing_token = fencing_token - 1 WHERE id=$1`, jobID); err == nil {
		t.Fatal("worker fencing-token regression accepted")
	}
	// Sequence reset denied (USAGE+SELECT only, no UPDATE on sequences).
	if _, err := wpool.Exec(ctx, `SELECT setval('payment_intent_events_id_seq', 1)`); err == nil {
		t.Fatal("worker sequence reset accepted")
	}
	// Allocation amount mutation denied (column-scoped grant).
	if _, err := wpool.Exec(ctx, `UPDATE split_allocations SET amount_kobo = 1`); err == nil {
		t.Fatal("worker allocation amount mutation accepted")
	}
	// Audit tampering denied.
	if _, err := wpool.Exec(ctx, `DELETE FROM audit_events`); err == nil {
		t.Fatal("worker audit delete accepted")
	}
	// Direct ledger insert denied after revocation.
	if _, err := wpool.Exec(ctx, `INSERT INTO ledger_transactions (reference, kind, description) VALUES ('ck-direct','deposit','x')`); err == nil {
		t.Fatal("worker direct ledger INSERT accepted")
	}
	// Legitimate worker queue ops still work: heartbeat-style lease
	// extension for its own current claim (token unchanged).
	if tag, err := wpool.Exec(ctx, `UPDATE jobs SET lease_expires_at = now() + interval '1 minute', heartbeat_at = now()
		WHERE id=$1 AND status='running' AND locked_by='worker-a' AND fencing_token=5`, jobID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("legitimate worker heartbeat rows=%d err=%v", tag.RowsAffected(), err)
	}
	// Fabricated funding reservation with nonexistent attempt: FK denies
	// (documented residual: with a real attempt id the worker grant
	// permits the insert — service fencing is the binding boundary).
	if _, err := wpool.Exec(ctx, `INSERT INTO provider_funding_reservations (provider, intent_id, attempt_id, amount_kobo, fee_kobo, currency, status)
		VALUES ('paystack', gen_random_uuid(), gen_random_uuid(), 100, 0, 'NGN', 'active')`); err == nil {
		t.Fatal("worker fabricated funding reservation with fake FKs accepted")
	}
	_ = database.ErrNotFound
	var _ = errors.Is
	var _ = time.Now
}
