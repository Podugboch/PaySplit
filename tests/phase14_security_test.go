package tests

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Phase 14 (Security 2.0): maker-checker dual authorization.

func (h *harness) p14User(t *testing.T, email, role string) (uuid.UUID, string) {
	t.Helper()
	h.register(email)
	uid := h.phase11UserID(t, email)
	if role != "" {
		h.p13Grant(t, uid, role)
	}
	access, _ := h.login(email)
	return uid, access
}

func (h *harness) p14CreateIntent(t *testing.T, makerToken, op, target, idem string) string {
	t.Helper()
	params := map[string]any{"provider": target}
	if op == "routing.enable" {
		gen, err := approvals.ProviderGeneration(h.ctx, h.db.Pool, target)
		if err != nil {
			t.Fatal(err)
		}
		params["generation"] = gen
	}
	resp := h.expect("POST", "/v1/approvals/intents", map[string]any{
		"operation_type": op, "target_type": "provider", "target_id": target,
		"reason": "dual control acceptance", "idempotency_key": idem,
		"params": params,
	}, makerToken, http.StatusCreated)
	return resp["data"].(map[string]any)["id"].(string)
}

func TestPhase14SelfApprovalAndIndependentApproval(t *testing.T) {
	h := newHarness(t)
	makerID, makerTok := h.p14User(t, "p14-maker@example.com", rbac.RoleSecurityAdmin)
	_, checkerTok := h.p14User(t, "p14-checker@example.com", rbac.RoleSecurityAdmin)

	intentID := h.p14CreateIntent(t, makerTok, "salary.resume", "global", "p14-resume-1")

	// Self-approval (same identity, fresh session via second login) rejected.
	secondSession, _ := h.login("p14-maker@example.com")
	h.expect("POST", "/v1/approvals/intents/"+intentID+"/approve", map[string]any{"reason": "self"}, secondSession, http.StatusBadRequest)

	// Independent checker approves.
	h.expect("POST", "/v1/approvals/intents/"+intentID+"/approve", map[string]any{"reason": "reviewed"}, checkerTok, http.StatusOK)

	// Duplicate decision by same checker rejected (unique per checker).
	h.expect("POST", "/v1/approvals/intents/"+intentID+"/approve", map[string]any{"reason": "again"}, checkerTok, http.StatusConflict)

	// Resume endpoint consumes the approval exactly once.
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": true, "reason": "acceptance setup"}, makerTok, http.StatusOK)
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": false, "reason": "acceptance resume", "approval_intent_id": intentID}, makerTok, http.StatusOK)
	// Replay: consumed intent cannot authorize a second resume.
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": true, "reason": "re-suspend"}, makerTok, http.StatusOK)
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": false, "reason": "replay attempt", "approval_intent_id": intentID}, makerTok, http.StatusConflict)
	_ = makerID
}

func TestPhase14ResumeRequiresApproval(t *testing.T) {
	h := newHarness(t)
	_, tok := h.p14User(t, "p14-resume@example.com", rbac.RoleSecurityAdmin)
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": true, "reason": "setup"}, tok, http.StatusOK)
	// Resume without intent: rejected (fail closed, asymmetry preserved).
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": false, "reason": "no approval"}, tok, http.StatusBadRequest)
	// Suspend (stop) remains single-actor.
	h.expect("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": true, "reason": "stop again"}, tok, http.StatusOK)
}

func TestPhase14ConcurrentDecisionsExactlyOnce(t *testing.T) {
	h := newHarness(t)
	_, makerTok := h.p14User(t, "p14-conc-maker@example.com", rbac.RoleSecurityAdmin)
	checkerID, checkerTok := h.p14User(t, "p14-conc-checker@example.com", rbac.RoleSecurityAdmin)
	_ = checkerID
	intentID := h.p14CreateIntent(t, makerTok, "salary.resume", "global", "p14-conc-1")

	svc := approvals.NewService(h.db)
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- svc.Decide(context.Background(), mustUUID(t, checkerTokUser(t, h, checkerTok)), mustUUID(t, intentID), true, "race", nil, "", "127.0.0.1")
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent approvals succeeded %d times, want exactly 1", successes)
	}
}

func checkerTokUser(t *testing.T, h *harness, tok string) string {
	t.Helper()
	var id uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM users WHERE email='p14-conc-checker@example.com'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id.String()
}

func mustUUID(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPhase14ServiceLevelGuards(t *testing.T) {
	h := newHarness(t)
	svc := approvals.NewService(h.db)
	h.register("p14-svc-maker@example.com")
	maker := h.phase11UserID(t, "p14-svc-maker@example.com")
	// Direct service checks with synthetic identities:
	// create requires maker permission (default-deny for plain user).
	plain := uuid.New()
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1,'p14-plain@example.com','x')`, plain); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateIntent(context.Background(), plain, approvals.CreateInput{
		OperationType: "salary.resume", Reason: "plain user attempt", IdempotencyKey: "plain-1",
	}); err == nil {
		t.Fatal("intent creation by unauthorized maker succeeded")
	}
	// Unknown operation rejected.
	privileged := uuid.New()
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1,'p14-priv@example.com','x','admin')`, privileged); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateIntent(context.Background(), privileged, approvals.CreateInput{
		OperationType: "bogus.operation", Reason: "unknown op attempt", IdempotencyKey: "bogus-1",
	}); err == nil {
		t.Fatal("unknown operation intent created")
	}
	// Expired intent cannot be decided.
	if _, err := h.db.Pool.Exec(h.ctx,
		`INSERT INTO approval_intents (operation_type, policy_version, maker_id, intent_hash, idempotency_key, state, expires_at)
		 VALUES ('salary.resume', 1, $1, 'deadbeef', 'expired-1', 'PENDING', now() - interval '1 minute')`, maker); err != nil {
		t.Fatal(err)
	}
	var expiredID uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM approval_intents WHERE idempotency_key='expired-1'`).Scan(&expiredID); err != nil {
		t.Fatal(err)
	}
	err := svc.Decide(context.Background(), privileged, expiredID, true, "too late", nil, "", "127.0.0.1")
	if !errors.Is(err, approvals.ErrExpired) {
		t.Fatalf("expired decide err=%v, want ErrExpired", err)
	}
	var state string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT state FROM approval_intents WHERE id=$1`, expiredID).Scan(&state); err != nil || state != "EXPIRED" {
		t.Fatalf("state=%q err=%v, want EXPIRED persisted", state, err)
	}
	// Direct-SQL parameter tamper blocked by immutability trigger.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE approval_intents SET amount_kobo = 999 WHERE id=$1`, expiredID); err == nil {
		t.Fatal("intent parameter UPDATE permitted")
	}
	// Posting function rejects fabricated approval intent id.
	var a, b uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side) VALUES ('ASSET:P14_A','A','asset','debit') RETURNING id`).Scan(&a); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side) VALUES ('LIABILITY:P14_B','B','liability','credit') RETURNING id`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	var txID uuid.UUID
	err = h.db.Pool.QueryRow(h.ctx,
		`SELECT post_ledger_transaction_with_approval($1,'payout_settle','forged',NULL,$2,$3,$4,$5)`,
		"p14-forged-"+uuid.NewString(), []uuid.UUID{a, b}, []string{"debit", "credit"}, []int64{100, 100}, uuid.New()).Scan(&txID)
	if err == nil {
		t.Fatal("posting with fabricated intent accepted")
	}
	_ = strings.Contains
	_ = time.Now
	var _ = pgx.TxOptions{}
}
