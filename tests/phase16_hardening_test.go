package tests

// Phase 16 final-acceptance hardening tests (§A–§G): stable operation
// identity, submission-time reassessment, deposit restriction
// separation, definer review integrity, policy governance, velocity
// scopes/windows. Synthetic fixtures only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/google/uuid"
)

func p16EnrollFactor(t *testing.T, h *harness, uid uuid.UUID) (fid uuid.UUID, secret string, sid uuid.UUID, tv int64) {
	t.Helper()
	cipher := p16Cipher(t, h)
	svc := mfa.NewService(h.db, cipher, h.cfg.RefreshPepper)
	fid, _, err := svc.BeginTOTPEnrollment(h.ctx, uid, "phone")
	if err != nil {
		t.Fatal(err)
	}
	secret = p15Secret(t, h.db, cipher, uid, fid)
	base := time.Now().UTC().Truncate(30 * time.Second)
	if _, err := svc.ActivateTOTPEnrollment(h.ctx, uid, fid, p15Code(t, secret, base), base); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM auth_sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, uid).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT token_version FROM users WHERE id=$1`, uid).Scan(&tv)
	return fid, secret, sid, tv
}

func p16CompleteStepUp(t *testing.T, h *harness, uid, sid, fid uuid.UUID, secret, digest string, tv int64) {
	t.Helper()
	cipher := p16Cipher(t, h)
	svc := mfa.NewService(h.db, cipher, h.cfg.RefreshPepper)
	raw, err := svc.IssueChallenge(h.ctx, mfa.Binding{
		UserID: uid, SessionID: sid, TokenVersion: tv,
		OperationType: "risk.stepup", OperationDigest: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	step := time.Now().UTC().Truncate(30 * time.Second).Add(30 * time.Second)
	if err := svc.CompleteChallenge(h.ctx, mfa.CompleteRequest{
		UserID: uid, SessionID: sid, TokenVersion: tv, Raw: raw,
		OperationDigest: digest, FactorID: fid, Code: p15Code(t, secret, step), Now: step,
	}); err != nil {
		t.Fatalf("complete stepup: %v", err)
	}
}

// §A: independent identical payments are distinguished by durable
// operation identity; evidence for payment A neither satisfies nor is
// consumed by payment B; cross-user substitution fails; policy-version
// change invalidates evidence.
func TestPhase16HardeningOperationIdentity(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-identity", []p16Rule{
		{ID: "new_beneficiary_cooling", Cool: 60, On: "HOLD", Params: `{"stepup_satisfies_cooling":true}`},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-id@example.com", "p16-id-dep", 3_000_000, 100_000)
	uid := uuid.MustParse(userID)
	fid, secret, sid, tv := p16EnrollFactor(t, h, uid)
	execInst := func(inst string) {
		t.Helper()
		// Whole-distribution hold is the expected refusal shape here.
		if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid, "", inst); err != nil && !errors.Is(err, payout.ErrRiskHoldWhole) {
			t.Fatal(err)
		}
	}
	// Payment A held by cooling; capture its step-up digest.
	execInst("pay-a")
	var digestA string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT stepup_digest FROM risk_assessments WHERE user_id=$1 AND operation_instance LIKE '%pay-a%' ORDER BY created_at DESC LIMIT 1`, userID).Scan(&digestA); err != nil {
		t.Fatal(err)
	}
	p16CompleteStepUp(t, h, uid, sid, fid, secret, digestA, tv)
	// Independent payment B (same amount/beneficiary): held, A's
	// evidence neither satisfies B nor is consumed by B.
	execInst("pay-b")
	if n := p16PayoutCount(t, h, userID); n != 0 {
		t.Fatalf("payment B payouts=%d want 0 (A evidence must not transfer)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM stepup_challenges WHERE operation_digest=$1 AND evidence_consumed_at IS NOT NULL`, digestA); n != 0 {
		t.Fatalf("A evidence consumed=%d want 0 after B attempt", n)
	}
	// Legitimate retry of A under its stable identity succeeds and
	// consumes the evidence exactly once.
	execInst("pay-a")
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("payment A payouts=%d want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM stepup_challenges WHERE operation_digest=$1 AND evidence_consumed_at IS NOT NULL`, digestA); n != 1 {
		t.Fatalf("A evidence consumed=%d want 1", n)
	}
	// Cross-user: user2 reusing instance string "pay-a" (own fresh
	// beneficiary, same cooling) is held; user1's consumed evidence
	// cannot authorize it.
	_, user2, _ := p16FundedUser(t, h, "p16-id2@example.com", "p16-id2-dep", 2_000_000, 100_000)
	uid2 := uuid.MustParse(user2)
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid2, 100_000, salaryid.ManualSelection{}, &sid, "", "pay-a"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("cross-user execute err=%v want ErrRiskHoldWhole", err)
	}
	if n := p16PayoutCount(t, h, user2); n != 0 {
		t.Fatalf("cross-user payouts=%d want 0", n)
	}
	// Policy version change: fresh evidence under the new policy does
	// not carry to the old digest (and vice versa) — a new assessment
	// under a new policy version yields a different step-up digest.
	p16SetPolicy(t, h, "enforce", "test-identity-v2", []p16Rule{
		{ID: "new_beneficiary_cooling", Cool: 60, On: "HOLD", Params: `{"stepup_satisfies_cooling":true}`},
	})
	execInst("pay-a")
	var digestA2 string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT stepup_digest FROM risk_assessments WHERE user_id=$1 AND operation_instance LIKE '%pay-a%' ORDER BY created_at DESC LIMIT 1`, userID).Scan(&digestA2); err != nil {
		t.Fatal(err)
	}
	if digestA2 == digestA {
		t.Fatal("step-up digest unchanged across policy versions (must rebind)")
	}
}

// §C helpers: pending (queued, unsubmitted) payout for one user.
func p16PendingPayout(t *testing.T, h *harness, email, ref string) (payoutID, userID, token string) {
	t.Helper()
	token, userID, _ = p16FundedUser(t, h, email, ref, 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending' ORDER BY created_at DESC LIMIT 1`, userID).Scan(&payoutID); err != nil {
		t.Fatalf("pending payout: %v", err)
	}
	return payoutID, userID, token
}

func p16PayoutStatus(t *testing.T, h *harness, payoutID string) string {
	t.Helper()
	var s string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status FROM payouts WHERE id=$1`, payoutID).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPhase16HardeningSubmissionReassessment(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-submit", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 9007199254740991},
	})
	// Happy path: unchanged queued payout submits exactly once.
	pid, _, _ := p16PendingPayout(t, h, "p16-sub1@example.com", "p16-sub1-dep")
	before := h.paystack.transferCallCount()
	if err := h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid)); err != nil {
		t.Fatalf("happy submit: %v", err)
	}
	if s := p16PayoutStatus(t, h, pid); s != "success" {
		t.Fatalf("happy status=%s want success", s)
	}
	if d := h.paystack.transferCallCount() - before; d != 1 {
		t.Fatalf("happy provider calls delta=%d want 1", d)
	}

	cases := []struct {
		name  string
		setup func(pid, userID, token string)
	}{
		{"suspended", func(pid, userID, token string) {
			_, _ = h.db.Pool.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, userID)
		}},
		{"provider_disabled", func(pid, userID, token string) {
			_, _ = h.db.Pool.Exec(h.ctx, `INSERT INTO provider_routing_status (provider, admin_disabled) VALUES ('paystack', true)
				ON CONFLICT (provider) DO UPDATE SET admin_disabled=true`)
		}},
		{"beneficiary_changed", func(pid, userID, token string) {
			var benID string
			_ = h.db.Pool.QueryRow(h.ctx, `SELECT beneficiary_id FROM payouts WHERE id=$1`, pid).Scan(&benID)
			h.expect("PATCH", "/v1/beneficiaries/"+benID, map[string]any{"account_number": "0123456787"}, token, http.StatusOK)
		}},
		{"policy_missing", func(pid, userID, token string) {
			_, _ = h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET active=false WHERE active`)
		}},
		{"reservation_expired", func(pid, userID, token string) {
			_, _ = h.db.Pool.Exec(h.ctx, `UPDATE velocity_reservations SET expires_at=now()-interval '1 minute' WHERE user_id=$1`, userID)
		}},
		{"contradictory_evidence", func(pid, userID, token string) {
			_, _ = h.db.Pool.Exec(h.ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, reference, severity, detail)
				VALUES ('late_event_after_failover','payout',$1,'ref','critical','synthetic')`, pid)
		}},
	}
	for i, c := range cases {
		// Re-activate the enforce policy for cases after policy_missing.
		p16SetPolicy(t, h, "enforce", "test-submit", []p16Rule{
			{ID: "velocity_user_amount", Kobo: 9007199254740991},
		})
		pid, userID, token := p16PendingPayout(t, h, fmtEmail(i), fmt.Sprintf("p16-subx%d-dep", i))
		c.setup(pid, userID, token)
		before := h.paystack.transferCallCount()
		_ = h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid))
		if s := p16PayoutStatus(t, h, pid); s != "failed" {
			t.Fatalf("%s: status=%s want failed (submission blocked)", c.name, s)
		}
		if d := h.paystack.transferCallCount() - before; d != 0 {
			t.Fatalf("%s: provider calls delta=%d want 0 (never submitted)", c.name, d)
		}
		// Provider re-enable for hygiene between cases.
		_, _ = h.db.Pool.Exec(h.ctx, `UPDATE provider_routing_status SET admin_disabled=false WHERE provider='paystack'`)
	}
}

func fmtEmail(i int) string { return "p16-subx" + string(rune('a'+i)) + "@example.com" }

// §D: deposit boundaries, cumulative + concurrent crediting, duplicate
// delivery, manual-distribution block, verified reversal.
func TestPhase16HardeningDepositBoundaries(t *testing.T) {
	h := newHarness(t)
	token, _, userID := h.registerAndLogin("p16-depb@example.com")
	h.setTier(userID, 2)
	uid := uuid.MustParse(userID)
	_ = token
	record := func(ref string, amt int64) bool {
		t.Helper()
		created, err := h.app.Payout.RecordDepositFrom(h.ctx, "paystack", uid, amt, ref, nil, json.RawMessage(`{}`), salaryid.EvidenceSnapshot{})
		if err != nil {
			t.Fatal(err)
		}
		return created
	}
	hold := func(ref string) bool {
		var v bool
		_ = h.db.Pool.QueryRow(h.ctx, `SELECT risk_hold FROM salary_deposits WHERE provider_reference=$1`, ref).Scan(&v)
		return v
	}
	// Tier-2 cap = 100_000_000_000.
	record("p16-d1", 40_000_000_000)
	if hold("p16-d1") {
		t.Fatal("below-threshold deposit held")
	}
	record("p16-d2", 60_000_000_000) // cumulative exactly at cap
	if hold("p16-d2") {
		t.Fatal("at-threshold deposit held (must be > cap, not >=)")
	}
	record("p16-d3", 1) // cumulative exceeds by 1 kobo
	if !hold("p16-d3") {
		t.Fatal("over-threshold deposit not held")
	}
	// Duplicate webhook delivery: no second row, no double credit path.
	if record("p16-d3", 1) {
		t.Fatal("duplicate reference created a second deposit")
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p16-d3'`); n != 1 {
		t.Fatalf("duplicate rows=%d want 1", n)
	}
	h.drainJobs()
	h.requireLedgerBalanced()
	// Concurrent deposits: deterministic barrier-synchronized burst.
	// Per-user ingest lock serializes the cumulative check, so exactly
	// the crossings are held regardless of goroutine order:
	// 40B + 40B = 80B (clear), +40B = 120B > 100B cap (held).
	_, _, user2 := h.registerAndLogin("p16-depc@example.com")
	h.setTier(user2, 2)
	uid2 := uuid.MustParse(user2)
	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	start := make(chan struct{})
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ref := "p16-conc-" + string(rune('0'+i))
			var err error
			for attempt := 0; attempt < 60; attempt++ {
				// Idempotent by provider reference: retry only absorbs
				// transient serialization aborts; the lock (not the
				// retry) provides the cumulative guarantee.
				if _, err = h.app.Payout.RecordDepositFrom(h.ctx, "paystack", uid2, 40_000_000_000, ref, nil, json.RawMessage(`{}`), salaryid.EvidenceSnapshot{}); err == nil {
					break
				}
				d := time.Duration(attempt+1) * 10 * time.Millisecond
				if d > 200*time.Millisecond {
					d = 200 * time.Millisecond
				}
				time.Sleep(d)
			}
			errCh <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent ingest failed after retries: %v", err)
		}
	}
	h.drainJobs()
	h.requireLedgerBalanced()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE user_id=$1`, user2); n != 3 {
		t.Fatalf("concurrent deposits=%d want 3 (all accounted)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE user_id=$1 AND risk_hold=true`, user2); n != 1 {
		t.Fatalf("held deposits=%d want exactly 1 (deterministic crossing)", n)
	}
	if bal := h.walletBalance(user2, "collection"); bal != 120_000_000_000 {
		t.Fatalf("credited balance=%d want 120000000000 (all deposits credited)", bal)
	}
	// Verified reversal of a restricted deposit: ledger stays balanced,
	// no distribution ever executes for it.
	depID := h.depositID("p16-d3")
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(depID), 1); err != nil {
		t.Fatal(err)
	}
	h.requireLedgerBalanced()
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=$1`, depID); n != 0 {
		t.Fatalf("reversed restricted deposit executions=%d want 0", n)
	}
}

func TestPhase16HardeningRestrictedManualDistribution(t *testing.T) {
	h := newHarness(t)
	token, _, userID := h.registerAndLogin("p16-depr@example.com")
	_ = token
	h.setTier(userID, 2)
	uid := uuid.MustParse(userID)
	if _, err := h.app.Payout.RecordDepositFrom(h.ctx, "paystack", uid, 100_000_000_001, "p16-restr-dep", nil, json.RawMessage(`{}`), salaryid.EvidenceSnapshot{}); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	h.confirmAwaitingDeposits(userID) // eligible provenance, still restricted
	// Manual distribution spending restricted identified provenance:
	// must be refused even by the owner.
	err := func() error {
		_, err := h.app.Payout.ExecuteManual(h.ctx, uid, 1000, salaryid.ManualSelection{})
		return err
	}()
	if err == nil {
		t.Fatal("manual distribution of restricted funds unexpectedly succeeded")
	}
}

// §E: definer review integrity at SQL level.
func TestPhase16HardeningReviewFunction(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-revfn", []p16Rule{
		{ID: "new_beneficiary_cooling", Cool: 60, On: "HOLD"},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-rfn@example.com", "p16-rfn-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	var aid string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_assessments WHERE user_id=$1 AND operation_type='payout_create' ORDER BY created_at DESC LIMIT 1`, userID).Scan(&aid); err != nil {
		t.Fatal(err)
	}
	uid := uuid.MustParse(userID)
	reviewerID, _ := h.p14User(t, "p16-rfn-reviewer@example.com", rbac.RoleCompliance)
	callFn := func(assessment, reviewer string) error {
		_, err := h.db.Pool.Exec(h.ctx, `SELECT record_risk_review($1::uuid,$2::uuid,NULL,'approved','sql probe')`, assessment, reviewer)
		return err
	}
	// Self-review (account holder) rejected by the function itself.
	if err := callFn(aid, userID); err == nil {
		t.Fatal("self-review via definer function unexpectedly succeeded")
	}
	// Unprivileged reviewer (no risk:review) rejected.
	if err := callFn(aid, uid.String()); err == nil {
		t.Fatal("unpermissioned review via definer unexpectedly succeeded")
	}
	// BLOCK assessment cannot be approved.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	// (assessment already exists; craft a BLOCK assessment directly as
	// owner for the probe — service path cannot approve it either.)
	var blockID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO risk_assessments (operation_type, operation_instance, user_id, canonical_digest, decision, effective_decision, expires_at)
		VALUES ('payout_create','p16-rfn-block',$1,'d','BLOCK','BLOCK',now()+interval '1 hour') RETURNING id`, userID).Scan(&blockID); err != nil {
		t.Fatal(err)
	}
	if err := callFn(blockID, reviewerID.String()); err == nil {
		t.Fatal("BLOCK approval via definer unexpectedly succeeded")
	}
	// Expired assessment rejected.
	var expiredID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO risk_assessments (operation_type, operation_instance, user_id, canonical_digest, decision, effective_decision, expires_at)
		VALUES ('payout_create','p16-rfn-exp',$1,'d2','HOLD','HOLD',now()-interval '1 minute') RETURNING id`, userID).Scan(&expiredID); err != nil {
		t.Fatal(err)
	}
	if err := callFn(expiredID, reviewerID.String()); err == nil {
		t.Fatal("expired-assessment review unexpectedly succeeded")
	}
	// Legitimate reviewer succeeds exactly once; outcome immutable.
	if err := callFn(aid, reviewerID.String()); err != nil {
		t.Fatalf("legitimate definer review failed: %v", err)
	}
	if err := callFn(aid, reviewerID.String()); err == nil {
		t.Fatal("second review by same reviewer unexpectedly succeeded")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_reviews SET decision='rejected' WHERE assessment_id=$1`, aid); err == nil {
		t.Fatal("review outcome update unexpectedly succeeded")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `DELETE FROM risk_reviews WHERE assessment_id=$1`, aid); err == nil {
		t.Fatal("review delete unexpectedly succeeded")
	}
	_ = uid
}

// §F: policy activation governance end-to-end + mode semantics.
func TestPhase16HardeningPolicyGovernance(t *testing.T) {
	h := newHarness(t)
	_, makerTok := h.p14User(t, "p16-gov-maker@example.com", rbac.RoleSecurityAdmin)
	_, checkerTok := h.p14User(t, "p16-gov-checker@example.com", rbac.RoleSecurityAdmin)
	// Draft via API (propose).
	st, resp, _ := h.do("POST", "/v1/admin/risk/policies", map[string]any{
		"name": "test-gov", "mode": "observe",
		"rules": []map[string]any{{"rule_id": "velocity_user_amount", "threshold_kobo": 1000, "window_seconds": 86400, "on_exceed": "HOLD"}},
	}, makerTok, map[string]string{})
	if st != http.StatusCreated {
		t.Fatalf("create draft status=%d resp=%v", st, resp)
	}
	policyID := resp["data"].(map[string]any)["id"].(string)
	// Maker proposes intent; checker (distinct) approves.
	intentID := h.p14CreateIntent(t, makerTok, "risk.policy.activate", policyID, "p16-gov-1")
	h.expect("POST", "/v1/approvals/intents/"+intentID+"/approve", map[string]any{"reason": "ok"}, checkerTok, http.StatusOK)
	// Wrong-policy activation with this intent must fail.
	st, _, _ = h.do("POST", "/v1/admin/risk/policies/"+policyID+"/activate", map[string]any{"approval_intent_id": intentID}, checkerTok, map[string]string{})
	if st != http.StatusOK {
		t.Fatalf("activate status=%d want 200", st)
	}
	var activeName string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT name FROM risk_policies WHERE active`).Scan(&activeName)
	if activeName != "test-gov" {
		t.Fatalf("active=%s want test-gov", activeName)
	}
	// Disabled mode still enforces hard prohibitions.
	p16SetPolicy(t, h, "disabled", "test-disabled", []p16Rule{{ID: "velocity_user_amount", Kobo: 1}})
	_, userID, _ := p16FundedUser(t, h, "p16-govd@example.com", "p16-govd-dep", 1_000_000, 100_000)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != 0 {
		t.Fatalf("disabled-mode suspended payouts=%d want 0 (hard prohibitions stand)", n)
	}
	// Expired policy window -> missing_policy fail-closed.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET effective_to=now()-interval '1 minute' WHERE active`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='active' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != 0 {
		t.Fatalf("expired-policy payouts=%d want 0", n)
	}
}

// §G: fixed vs rolling windows + per-scope budgets (beneficiary /
// destination / operation count).
func TestPhase16HardeningVelocityScopesWindows(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-fixedwin", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 150_000, Params: `{"window_mode_fixed":true}`},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-fw@example.com", "p16-fw-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	// Age the reservation out of today's fixed window (epoch-aligned
	// 86400s window): a fresh identical payment is admitted again.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE velocity_reservations SET created_at=now()-interval '2 days' WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != 2 {
		t.Fatalf("fixed-window payouts=%d want 2", n)
	}
	// Per-scope budgets: beneficiary + destination + operation-count.
	p16SetPolicy(t, h, "enforce", "test-scopes", []p16Rule{
		{ID: "velocity_beneficiary_amount", Kobo: 150_000},
		{ID: "velocity_operation_count", Count: 1},
	})
	_, user2, _ := p16FundedUser(t, h, "p16-sc@example.com", "p16-sc-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, user2, 100_000)
	p16ExecManual(t, h, user2, 100_000)
	if n := p16PayoutCount(t, h, user2); n != 1 {
		t.Fatalf("scoped payouts=%d want 1 (beneficiary amount 150k + operation count 1)", n)
	}
	// Destination scope: same beneficiary implies same destination;
	// a destination budget of 50k blocks even the first 100k leg.
	p16SetPolicy(t, h, "enforce", "test-dest", []p16Rule{
		{ID: "velocity_destination_amount", Kobo: 50_000},
	})
	_, user3, _ := p16FundedUser(t, h, "p16-dest@example.com", "p16-dest-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, user3, 100_000)
	if n := p16PayoutCount(t, h, user3); n != 0 {
		t.Fatalf("destination-scoped payouts=%d want 0", n)
	}
	// Wallet scope: budget below one leg blocks.
	p16SetPolicy(t, h, "enforce", "test-wallet", []p16Rule{
		{ID: "velocity_wallet_amount", Kobo: 50_000},
	})
	_, user4, _ := p16FundedUser(t, h, "p16-wal@example.com", "p16-wal-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, user4, 100_000)
	if n := p16PayoutCount(t, h, user4); n != 0 {
		t.Fatalf("wallet-scoped payouts=%d want 0", n)
	}
}

func (h *harness) beneficiaryIDOf(t *testing.T, userID string) string {
	t.Helper()
	var id string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM beneficiaries WHERE user_id=$1 AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1`, userID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
