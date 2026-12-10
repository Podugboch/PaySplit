package tests

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/auth"
	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Phase 15 conditional-checkpoint focused verification (§A–§C).

func TestPhase15CheckpointLegacyAdmin(t *testing.T) {
	h := newHarnessMFA(t, true)
	ctx := h.ctx
	repo := rbac.NewRepository()
	priv := func(uid uuid.UUID) bool {
		t.Helper()
		ok, err := repo.HasPrivilegedRole(ctx, h.db.Pool, uid)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// Ordinary customer (fallback includes payout:retry:propose): NOT privileged.
	h.register("ckpt-cust@example.com")
	custID := h.phase11UserID(t, "ckpt-cust@example.com")
	if priv(custID) {
		t.Fatal("ordinary customer classified privileged via fallback permissions")
	}
	// Explicit assignment: privileged.
	h.p13Grant(t, custID, rbac.RoleSecurityAdmin)
	if !priv(custID) {
		t.Fatal("explicitly assigned security_admin not privileged")
	}
	// Unmigrated legacy administrator (role='admin', no assignments, no marker): privileged.
	h.register("ckpt-legacy@example.com")
	legacyID := h.phase11UserID(t, "ckpt-legacy@example.com")
	if _, err := h.db.Pool.Exec(ctx, `UPDATE users SET role='admin' WHERE id=$1`, legacyID); err != nil {
		t.Fatal(err)
	}
	if !priv(legacyID) {
		t.Fatal("unmigrated legacy administrator NOT detected as privileged (MFA evasion)")
	}
	// Login for legacy admin must be login_enroll, never a bare session.
	st, resp, _ := h.do("POST", "/v1/auth/login", map[string]any{"email": "ckpt-legacy@example.com", "password": testPassword}, "", map[string]string{})
	if st != http.StatusOK {
		t.Fatalf("legacy login status=%d", st)
	}
	if resp["data"].(map[string]any)["purpose"] != "login_enroll" {
		t.Fatalf("legacy admin login purpose=%v want login_enroll resp=%v", resp["data"].(map[string]any)["purpose"], resp)
	}
	// Legacy AAL1 session row for legacy admin: validator denies.
	sid := p15Session(t, h.db, legacyID)
	var tv int64
	_ = h.db.Pool.QueryRow(ctx, `SELECT token_version FROM users WHERE id=$1`, legacyID).Scan(&tv)
	validator := auth.NewSessionValidator(h.db)
	validator.SetMFA(nil, true)
	if _, err := validator.ValidateSession(ctx, principalForTest(legacyID, sid, tv)); err == nil {
		t.Fatal("legacy AAL1 session validated for legacy administrator")
	}
	// Previously migrated administrator with revoked assignments: no
	// fallback re-engagement → not privileged (default-deny stands).
	h.register("ckpt-migrated@example.com")
	migID := h.phase11UserID(t, "ckpt-migrated@example.com")
	if _, err := h.db.Pool.Exec(ctx, `INSERT INTO rbac_migrated_users (user_id) VALUES ($1)`, migID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(ctx, `UPDATE users SET role='admin' WHERE id=$1`, migID); err != nil {
		t.Fatal(err)
	}
	if priv(migID) {
		t.Fatal("migrated user with no assignments classified privileged via dead fallback")
	}
}

func principalForTest(uid, sid uuid.UUID, tv int64) middleware.Principal {
	return middleware.Principal{UserID: uid, SessionID: sid, TokenVersion: tv}
}

func TestPhase15CheckpointProviderGenerationCompat(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svc := approvals.NewService(h.db)
	makerID, _ := h.p14User(t, "ckpt-gen-maker@example.com", rbac.RoleSecurityAdmin)
	checkerID, _ := h.p14User(t, "ckpt-gen-checker@example.com", rbac.RoleSecurityAdmin)
	// Legacy generation-less approval: must be refused at consumption.
	it, err := svc.CreateIntent(ctx, makerID, approvals.CreateInput{
		OperationType: "routing.enable", TargetType: "provider", TargetID: "monnify",
		Params: map[string]any{"provider": "monnify"}, Reason: "legacy gen-less", IdempotencyKey: "ckpt-gen-legacy",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Decide(ctx, checkerID, it.ID, true, "ok", nil, "", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	err = h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return svc.ConsumeForRoutingEnableX(ctx, tx, it.ID, "monnify", checkerID, nil)
	})
	if !errors.Is(err, approvals.ErrInvalidState) {
		t.Fatalf("generation-less consume err=%v want ErrInvalidState", err)
	}
	// Repeated protective disables advance generation monotonically.
	for i := 0; i < 2; i++ {
		if err := svc2BumpGen(ctx, h.db, "monnify"); err != nil {
			t.Fatal(err)
		}
	}
	gen, err := approvals.ProviderGeneration(ctx, h.db.Pool, "monnify")
	if err != nil || gen != 2 {
		t.Fatalf("generation=%d err=%v want 2 after repeated disables", gen, err)
	}
	// Valid newly approved enablement at current generation succeeds.
	it2, err := svc.CreateIntent(ctx, makerID, approvals.CreateInput{
		OperationType: "routing.enable", TargetType: "provider", TargetID: "monnify",
		Params: map[string]any{"provider": "monnify", "generation": gen}, Reason: "fresh gen", IdempotencyKey: "ckpt-gen-fresh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Decide(ctx, checkerID, it2.ID, true, "ok", nil, "", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// Concurrent disablement (txA holds generation row lock) vs enable
	// consumption (txB must block, then fail on the newer generation).
	txA, err := h.db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := approvals.BumpProviderGeneration(ctx, txA, "monnify"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return svc.ConsumeForRoutingEnableX(ctx, tx, it2.ID, "monnify", checkerID, nil)
		})
	}()
	deadline := time.Now().Add(10 * time.Second)
	blocked := false
	for time.Now().Before(deadline) {
		var n int
		_ = h.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND state='active'`).Scan(&n)
		if n > 0 {
			blocked = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("enable consumption never blocked on generation row (overlap not established)")
	}
	if err := txA.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, approvals.ErrInvalidState) {
		t.Fatalf("concurrent disable vs enable err=%v want ErrInvalidState", err)
	}
}

func TestPhase15CheckpointConcurrentThrottleBudget(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	cipher := p15Cipher(t)
	svc := mfa.NewService(db, cipher, p15Pepper)
	uid := p15User(t, db, "ckpt-burst@example.com")
	base := time.Now().UTC().Truncate(30 * time.Second)
	fid, secret := p15SvcUser(t, db, svc, cipher, uid, base)
	// 20 genuinely concurrent wrong attempts released simultaneously.
	const burst = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- svc.VerifyTOTP(ctx, uid, fid, "000000", base.Add(30*time.Second))
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	admittedRejected := 0
	for e := range results {
		if e == nil {
			t.Fatal("wrong code accepted during burst")
		}
		admittedRejected++
	}
	if admittedRejected != burst {
		t.Fatalf("results=%d want %d", admittedRejected, burst)
	}
	// Exactly the 5-attempt budget was admitted/recorded; the rest were
	// rejected at admission without recording.
	var failures int
	var lockedUntil *time.Time
	if err := db.Pool.QueryRow(ctx, `SELECT failures, locked_until FROM mfa_attempts WHERE user_id=$1 AND bucket='totp'`, uid).Scan(&failures, &lockedUntil); err != nil {
		t.Fatal(err)
	}
	if failures != 5 {
		t.Fatalf("recorded failures=%d want exactly 5 (atomic budget)", failures)
	}
	if lockedUntil == nil || !lockedUntil.After(time.Now()) {
		t.Fatalf("expected active lock after burst, locked_until=%v", lockedUntil)
	}
	// Correct code is locked out now; after cooldown it succeeds.
	goodAt := base.Add(30 * time.Second)
	if err := svc.VerifyTOTP(ctx, uid, fid, p15Code(t, secret, goodAt), goodAt); !errors.Is(err, mfa.ErrInvalidCode) {
		t.Fatalf("correct code during lock err=%v", err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE mfa_attempts SET locked_until = now() - interval '1 second' WHERE user_id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	next := base.Add(60 * time.Second)
	if err := svc.VerifyTOTP(ctx, uid, fid, p15Code(t, secret, next), next); err != nil {
		t.Fatalf("correct code after cooldown: %v", err)
	}
	_ = mfa.ErrInvalidCode
	_ = http.StatusOK
}
