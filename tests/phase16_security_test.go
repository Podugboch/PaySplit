package tests

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/risk"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/migrations"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Phase 16 synthetic fixtures: all policies inserted here are labelled
// test-* (never production values), all funds/identities synthetic.

type p16Rule struct {
	ID     string
	Count  int64
	Kobo   int64
	Window int64
	On     string
	Cool   int64
	Params string
}

func p16SetPolicy(t *testing.T, h *harness, mode, name string, rules []p16Rule) {
	t.Helper()
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET active=false, effective_to=now() WHERE active`); err != nil {
		t.Fatal(err)
	}
	var ver int
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COALESCE(MAX(version),0)+1 FROM risk_policies`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO risk_policies (version,name,mode,active) VALUES ($1,$2,$3,true) RETURNING id`, ver, name, mode).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		params := r.Params
		if params == "" {
			params = "{}"
		}
		on := r.On
		if on == "" {
			on = "HOLD"
		}
		win := r.Window
		if win == 0 {
			win = 86400
		}
		if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO risk_policy_rules
			(policy_id,rule_id,scope,comparator,threshold_count,threshold_kobo,window_seconds,on_exceed,cooling_minutes,params)
			VALUES ($1,$2,'','gt',$3,$4,$5,$6,$7,$8::jsonb)`,
			id, r.ID, r.Count, r.Kobo, win, on, r.Cool, params); err != nil {
			t.Fatalf("rule %s: %v", r.ID, err)
		}
	}
}

// p16FundedUser registers a tier-2 user, credits a confirmed deposit
// (no rules yet, so funds rest in the collection wallet), then creates
// a beneficiary + fixed payout rule for ruleKobo.
func p16FundedUser(t *testing.T, h *harness, email, ref string, depositKobo, ruleKobo int64) (token, userID, benID string) {
	t.Helper()
	token, _, userID = h.registerAndLogin(email)
	h.setTier(userID, 2)
	benID = h.createBeneficiary(token)
	h.sendDeposit(ref, depositKobo, email)
	h.recordAndConfirmDeposit(userID, ref)
	h.drainJobs()
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": ruleKobo, "beneficiary_id": benID})
	return token, userID, benID
}

func p16ExecManual(t *testing.T, h *harness, userID string, amount int64) {
	t.Helper()
	uid := uuid.MustParse(userID)
	if _, err := h.app.Payout.ExecuteManual(h.ctx, uid, amount, salaryid.ManualSelection{}); err != nil {
		t.Fatalf("manual execute: %v", err)
	}
}

func p16PayoutCount(t *testing.T, h *harness, userID string) int {
	t.Helper()
	return h.count(`SELECT COUNT(*) FROM payouts WHERE user_id=$1`, userID)
}

func TestPhase16ObserveModeAdvisoryAndHardBlock(t *testing.T) {
	h := newHarness(t)
	// Tiny observe-mode velocity budget: decision computed HOLD, but
	// observe effective decision must ALLOW (pre-existing controls only).
	p16SetPolicy(t, h, "observe", "test-observe-tiny", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 1},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-obs@example.com", "p16-obs-dep", 1_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("observe mode payouts=%d want 1 (advisory only)", n)
	}
	var decision, effective, mode string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT decision, effective_decision, policy_mode FROM risk_assessments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, userID).
		Scan(&decision, &effective, &mode); err != nil {
		t.Fatal(err)
	}
	if decision != "HOLD" || effective != "ALLOW_SUBJECT_TO_POLICY" || mode != "observe" {
		t.Fatalf("assessment decision=%s effective=%s mode=%s want HOLD/ALLOW_SUBJECT_TO_POLICY/observe", decision, effective, mode)
	}

	// Hard prohibitions remain enforced in observe mode: suspension.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("suspended payouts=%d want 1 (hard BLOCK in observe)", n)
	}
	var code string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT decision FROM risk_assessments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, userID).Scan(&code); err != nil {
		t.Fatal(err)
	}
	if code != "BLOCK" {
		t.Fatalf("latest decision=%s want BLOCK", code)
	}
}

func TestPhase16MissingPolicyFailsClosed(t *testing.T) {
	h := newHarness(t)
	_, userID, _ := p16FundedUser(t, h, "p16-nopol@example.com", "p16-nopol-dep", 1_000_000, 100_000)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET active=false WHERE active`); err != nil {
		t.Fatal(err)
	}
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != 0 {
		t.Fatalf("payouts=%d want 0 (missing policy must fail closed)", n)
	}
	var reasons string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT reason_codes::text FROM risk_assessments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, userID).Scan(&reasons); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reasons, "missing_policy") {
		t.Fatalf("reasons=%s want missing_policy", reasons)
	}
}

func TestPhase16EnforceVelocitySequentialAndConcurrent(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-velocity", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 250_000},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-vel@example.com", "p16-vel-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	p16ExecManual(t, h, userID, 100_000) // 300k > 250k budget: leg held, no payout
	if n := p16PayoutCount(t, h, userID); n != 2 {
		t.Fatalf("sequential payouts=%d want exactly 2", n)
	}
	// Concurrent burst on a fresh user: exactly the budget-fitting prefix.
	_, user2, _ := p16FundedUser(t, h, "p16-vel2@example.com", "p16-vel2-dep", 2_000_000, 100_000)
	uid2 := uuid.MustParse(user2)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.app.Payout.ExecuteManual(h.ctx, uid2, 100_000, salaryid.ManualSelection{})
		}()
	}
	wg.Wait()
	if n := p16PayoutCount(t, h, user2); n != 2 {
		t.Fatalf("concurrent payouts=%d want exactly 2 (250k budget / 100k legs)", n)
	}
	// Reservations: one live user_total reservation per admitted payout.
	n := h.count(`SELECT COUNT(*) FROM velocity_reservations WHERE user_id=$1 AND scope_key LIKE 'user_total:%' AND state='reserved'`, user2)
	if n != 2 {
		t.Fatalf("live user_total reservations=%d want 2", n)
	}
}

func TestPhase16CoolingStepUpBinding(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-cooling", []p16Rule{
		{ID: "new_beneficiary_cooling", Cool: 60, On: "HOLD", Params: `{"stepup_satisfies_cooling":true}`},
	})
	token, userID, benID := p16FundedUser(t, h, "p16-cool@example.com", "p16-cool-dep", 2_000_000, 100_000)
	uid := uuid.MustParse(userID)
	var sid0 uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM auth_sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, uid).Scan(&sid0); err != nil {
		t.Fatal(err)
	}
	// Fresh beneficiary inside cooling: held, no payout. Stable client
	// operation instance identifies this intended payment across the
	// legitimate re-execution after step-up.
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid0, "", "p16-cool-op-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("cooling execute err=%v want ErrRiskHoldWhole", err)
	}
	if n := p16PayoutCount(t, h, userID); n != 0 {
		t.Fatalf("cooling payouts=%d want 0", n)
	}
	var stepDigest, assessmentID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id, stepup_digest FROM risk_assessments
		WHERE user_id=$1 AND operation_type='payout_create' ORDER BY created_at DESC LIMIT 1`, userID).
		Scan(&assessmentID, &stepDigest); err != nil {
		t.Fatal(err)
	}
	_ = benID
	// Risk-bound step-up: enroll+activate TOTP (service-level fixture),
	// issue+complete a challenge bound to the assessment step-up digest
	// on the API login session.
	cipher := p16Cipher(t, h)
	svc := mfa.NewService(h.db, cipher, h.cfg.RefreshPepper)
	fid, _, err := svc.BeginTOTPEnrollment(h.ctx, uid, "phone")
	if err != nil {
		t.Fatal(err)
	}
	secret := p15Secret(t, h.db, cipher, uid, fid)
	base := time.Now().UTC().Truncate(30 * time.Second)
	if _, err := svc.ActivateTOTPEnrollment(h.ctx, uid, fid, p15Code(t, secret, base), base); err != nil {
		t.Fatal(err)
	}
	var sid uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM auth_sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, uid).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	var tv int64
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT token_version FROM users WHERE id=$1`, uid).Scan(&tv)
	raw, err := svc.IssueChallenge(h.ctx, mfa.Binding{
		UserID: uid, SessionID: sid, TokenVersion: tv,
		OperationType: "risk.stepup", OperationDigest: stepDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	step := base.Add(30 * time.Second)
	if err := svc.CompleteChallenge(h.ctx, mfa.CompleteRequest{
		UserID: uid, SessionID: sid, TokenVersion: tv, Raw: raw,
		OperationDigest: stepDigest, FactorID: fid, Code: p15Code(t, secret, step), Now: step,
	}); err != nil {
		t.Fatalf("complete risk stepup: %v", err)
	}
	// Re-execute with the same session: evidence satisfies cooling
	// (policy permits), consumed atomically with the payout.
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid, "", "p16-cool-op-1"); err != nil {
		t.Fatal(err)
	}
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("post-stepup payouts=%d want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM stepup_challenges WHERE operation_digest=$1 AND evidence_consumed_at IS NOT NULL`, stepDigest); n != 1 {
		t.Fatalf("consumed risk stepup evidence=%d want 1", n)
	}
	_ = token
	// Evidence is single-use: another execute is held again by cooling.
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid, "", "p16-cool-op-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("replay execute err=%v want ErrRiskHoldWhole", err)
	}
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("replay payouts=%d want 1 (evidence must not replay)", n)
	}
}

func p16Cipher(t *testing.T, h *harness) *dataprotection.Cipher {
	t.Helper()
	c, err := dataprotection.ParseKeys(h.cfg.DataEncryptionKeys, h.cfg.DataEncryptionCurrentKID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPhase16BeneficiaryVersioningAndStaleBinding(t *testing.T) {
	h := newHarness(t)
	token, userID, benID := p16FundedUser(t, h, "p16-ver@example.com", "p16-ver-dep", 1_000_000, 100_000)
	var digest1 string
	var ver1 int
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT destination_digest, destination_version FROM beneficiaries WHERE id=$1`, benID).Scan(&digest1, &ver1); err != nil {
		t.Fatal(err)
	}
	if digest1 == "" || ver1 != 1 {
		t.Fatalf("initial digest=%q version=%d want non-empty/1", digest1, ver1)
	}
	// Name-only change: version unchanged.
	h.expect("PATCH", "/v1/beneficiaries/"+benID, map[string]any{"name": "Renamed"}, token, http.StatusOK)
	var verAfterName int
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT destination_version FROM beneficiaries WHERE id=$1`, benID).Scan(&verAfterName)
	if verAfterName != 1 {
		t.Fatalf("name-only version=%d want 1", verAfterName)
	}
	p16ExecManual(t, h, userID, 100_000)
	var assessedVer int
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT beneficiary_version FROM risk_assessments WHERE beneficiary_id=$1 ORDER BY created_at DESC LIMIT 1`, benID).Scan(&assessedVer); err != nil {
		t.Fatal(err)
	}
	if assessedVer != 1 {
		t.Fatalf("assessed version=%d want 1", assessedVer)
	}
	// Material change: version bump + digest change + changed_at set.
	h.expect("PATCH", "/v1/beneficiaries/"+benID, map[string]any{"account_number": "0123456788"}, token, http.StatusOK)
	var digest2 string
	var ver2 int
	var changedAt *time.Time
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT destination_digest, destination_version, destination_changed_at FROM beneficiaries WHERE id=$1`, benID).Scan(&digest2, &ver2, &changedAt); err != nil {
		t.Fatal(err)
	}
	if ver2 != 2 || digest2 == digest1 || digest2 == "" || changedAt == nil {
		t.Fatalf("after material change version=%d digest_changed=%v changed_at=%v", ver2, digest2 != digest1, changedAt)
	}
	// Destination-change cooling (enforce) now holds payment to v2
	// even though an ALLOW assessment exists for v1 (stale binding).
	p16SetPolicy(t, h, "enforce", "test-destcool", []p16Rule{
		{ID: "destination_change_cooling", Cool: 60, On: "HOLD", Params: `{"stepup_satisfies_cooling":false}`},
	})
	before := p16PayoutCount(t, h, userID)
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != before {
		t.Fatalf("v2 cooling payouts=%d want unchanged %d", n, before)
	}
	var latestVer int
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT beneficiary_version FROM risk_assessments WHERE beneficiary_id=$1 ORDER BY created_at DESC LIMIT 1`, benID).Scan(&latestVer)
	if latestVer != 2 {
		t.Fatalf("latest assessed version=%d want 2", latestVer)
	}
}

func TestPhase16DepositDailyHoldAndConfirmClears(t *testing.T) {
	h := newHarness(t)
	token, _, userID := h.registerAndLogin("p16-dep@example.com")
	_ = token
	h.setTier(userID, 2)
	// Tier-2 DepositDailyKobo in testConfig = 100_000_000_000. One
	// deposit above the rolling cap: credit preserved, distribution held.
	h.sendDeposit("p16-big-dep", 100_000_000_001, "p16-dep@example.com")
	h.drainJobs()
	var riskHold bool
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT risk_hold FROM salary_deposits WHERE provider_reference='p16-big-dep'`).Scan(&riskHold); err != nil {
		t.Fatal(err)
	}
	if !riskHold {
		t.Fatal("oversize deposit risk_hold=false want true")
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=(SELECT id FROM salary_deposits WHERE provider_reference='p16-big-dep')`); n != 0 {
		t.Fatalf("executions=%d want 0 while held", n)
	}
	if bal := h.walletBalance(userID, "collection"); bal < 100_000_000_000 {
		t.Fatalf("credited balance=%d want preserved credit", bal)
	}
	// Owner salary confirmation is provenance truth ONLY: it must NOT
	// clear the enforced velocity restriction (§D separation).
	h.confirmAwaitingDeposits(userID)
	var depID string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT id FROM salary_deposits WHERE provider_reference='p16-big-dep'`).Scan(&depID)
	if err := h.app.Queue.Enqueue(h.ctx, h.db.Pool, "process_salary_deposit", map[string]any{"deposit_id": depID}, time.Now()); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	var heldAfter bool
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT risk_hold FROM salary_deposits WHERE provider_reference='p16-big-dep'`).Scan(&heldAfter)
	if !heldAfter {
		t.Fatal("risk_hold cleared by owner confirmation — velocity restriction must require independent review")
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=(SELECT id FROM salary_deposits WHERE provider_reference='p16-big-dep')`); n != 0 {
		t.Fatalf("executions after owner confirm=%d want 0 (still restricted)", n)
	}
	// Independent review approves the deposit assessment -> hold clears.
	_, reviewerTok := h.p14User(t, "p16-dep-reviewer@example.com", rbac.RoleCompliance)
	var depAssessmentID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_assessments WHERE operation_type='deposit_ingest' AND operation_id=$1 ORDER BY created_at DESC LIMIT 1`, depID).Scan(&depAssessmentID); err != nil {
		t.Fatalf("deposit assessment: %v", err)
	}
	h.expect("POST", "/v1/risk/assessments/"+depAssessmentID+"/review", map[string]any{"decision": "approved", "reason": "source verified"}, reviewerTok, http.StatusOK)
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT risk_hold FROM salary_deposits WHERE provider_reference='p16-big-dep'`).Scan(&heldAfter)
	if heldAfter {
		t.Fatal("risk_hold still true after approved independent review")
	}
	if err := h.app.Queue.Enqueue(h.ctx, h.db.Pool, "process_salary_deposit", map[string]any{"deposit_id": depID}, time.Now()); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=(SELECT id FROM salary_deposits WHERE provider_reference='p16-big-dep')`); n != 1 {
		t.Fatalf("executions after review clearance=%d want 1", n)
	}
}

func TestPhase16ReviewWorkflowAndSelfReview(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-review", []p16Rule{
		{ID: "device_unfamiliar_review", On: "REQUIRE_INDEPENDENT_REVIEW"},
	})
	token, userID, _ := p16FundedUser(t, h, "p16-rev@example.com", "p16-rev-dep", 2_000_000, 100_000)
	uid := uuid.MustParse(userID)
	var sid uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM auth_sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, uid).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	// Forged device id + new beneficiary: compound -> review required.
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid, "forged-device-raw-value", "p16-rev-op-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("review execute err=%v want ErrRiskHoldWhole", err)
	}
	if n := p16PayoutCount(t, h, userID); n != 0 {
		t.Fatalf("review-held payouts=%d want 0", n)
	}
	var aid string
	var eff string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id, effective_decision FROM risk_assessments
		WHERE user_id=$1 AND operation_type='payout_create' ORDER BY created_at DESC LIMIT 1`, userID).Scan(&aid, &eff); err != nil {
		t.Fatal(err)
	}
	if eff != "REQUIRE_INDEPENDENT_REVIEW" {
		t.Fatalf("effective=%s want REQUIRE_INDEPENDENT_REVIEW", eff)
	}
	// Self-review: grant the owner compliance (risk:review), then try
	// to review their own assessment -> forbidden.
	h.p13Grant(t, uid, rbac.RoleCompliance)
	h.expect("POST", "/v1/risk/assessments/"+aid+"/review", map[string]any{"decision": "approved", "reason": "self"}, token, http.StatusForbidden)
	// Independent reviewer (different compliance user) approves.
	_, reviewerTok := h.p14User(t, "p16-reviewer@example.com", rbac.RoleCompliance)
	h.expect("POST", "/v1/risk/assessments/"+aid+"/review", map[string]any{"decision": "approved", "reason": "verified out of band"}, reviewerTok, http.StatusOK)
	// Re-execute with same forged device: review satisfied for this
	// canonical operation; payout proceeds.
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid, "forged-device-raw-value", "p16-rev-op-1"); err != nil {
		t.Fatal(err)
	}
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("post-review payouts=%d want 1", n)
	}
	// Reviewer cannot clear a BLOCK: suspend account (hard), assess,
	// then approval attempt must conflict.
	p16SetPolicy(t, h, "enforce", "test-review2", []p16Rule{
		{ID: "device_unfamiliar_review", On: "REQUIRE_INDEPENDENT_REVIEW"},
	})
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid, "forged-device-raw-value", "p16-rev-op-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("suspended execute err=%v want ErrRiskHoldWhole", err)
	}
	// The executed-instance guard held the execute above before
	// assessment; mint the BLOCK assessment directly for the probe.
	var blockID string
	{
		benUUID := uuid.MustParse(h.beneficiaryIDOf(t, userID))
		res, aerr := h.app.Risk.AssessStandalone(h.ctx, risk.OpInput{
			OperationType: risk.OpPayoutCreate, OperationInstance: "p16-rev-block-probe",
			UserID: uid, BeneficiaryID: &benUUID, AmountKobo: 100_000, RequireTier2: true,
		})
		if aerr != nil {
			t.Fatal(aerr)
		}
		if res.Decision != "BLOCK" {
			t.Fatalf("probe decision=%s want BLOCK", res.Decision)
		}
		blockID = res.AssessmentID.String()
	}
	st, _, _ := h.do("POST", "/v1/risk/assessments/"+blockID+"/review", map[string]any{"decision": "approved", "reason": "override"}, reviewerTok, map[string]string{})
	if st != http.StatusConflict {
		t.Fatalf("BLOCK review override status=%d want 409", st)
	}
}

func TestPhase16RetryRiskRefusalDoesNotBurnIntent(t *testing.T) {
	h := newHarness(t)
	token, userID, _ := p16FundedUser(t, h, "p16-retry@example.com", "p16-retry-dep", 3_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	h.drainJobs()
	var payoutID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='success'`, userID).Scan(&payoutID); err != nil {
		t.Fatal(err)
	}
	// Synthetic terminal failure (authoritative): flip to failed.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payouts SET status='failed' WHERE id=$1`, payoutID); err != nil {
		t.Fatal(err)
	}
	intentID := h.p14ApproveFor(t, token, "payout.retry.highrisk", payoutID, "p16-retry-intent-1")
	// Enforce cooling on the (new) beneficiary: retry must be refused
	// BEFORE intent consumption.
	p16SetPolicy(t, h, "enforce", "test-retrycool", []p16Rule{
		{ID: "new_beneficiary_cooling", Cool: 60, On: "HOLD", Params: `{"stepup_satisfies_cooling":false}`},
	})
	st, resp, _ := h.do("POST", "/v1/payouts/"+payoutID+"/retry", map[string]any{"approval_intent_id": intentID}, token, map[string]string{"Idempotency-Key": "p16-retry-1"})
	if st != http.StatusConflict {
		t.Fatalf("retry held status=%d resp=%v want 409 risk_hold", st, resp)
	}
	var state string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM approval_intents WHERE id=$1`, intentID).Scan(&state)
	if state != "APPROVED" {
		t.Fatalf("intent state=%s want APPROVED (not burned)", state)
	}
	// Age the beneficiary past cooling; same intent now succeeds.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE beneficiaries SET first_seen_at=now()-interval '2 hours', created_at=now()-interval '2 hours' WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	st, resp, _ = h.do("POST", "/v1/payouts/"+payoutID+"/retry", map[string]any{"approval_intent_id": intentID}, token, map[string]string{"Idempotency-Key": "p16-retry-2"})
	if st != http.StatusAccepted {
		t.Fatalf("retry after cooling status=%d resp=%v want 202", st, resp)
	}
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM approval_intents WHERE id=$1`, intentID).Scan(&state)
	if state != "EXECUTED" {
		t.Fatalf("intent state=%s want EXECUTED after successful retry", state)
	}
}

func TestPhase16ImmutabilityTriggers(t *testing.T) {
	h := newHarness(t)
	_, userID, _ := p16FundedUser(t, h, "p16-imm@example.com", "p16-imm-dep", 1_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	var aid string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_assessments WHERE user_id=$1 LIMIT 1`, userID).Scan(&aid); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_assessments SET decision='BLOCK' WHERE id=$1`, aid); err == nil {
		t.Fatal("assessment decision update unexpectedly succeeded")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `DELETE FROM risk_assessments WHERE id=$1`, aid); err == nil {
		t.Fatal("assessment delete unexpectedly succeeded")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policy_rules SET threshold_kobo=1 WHERE policy_id=(SELECT id FROM risk_policies WHERE active)`); err == nil {
		t.Fatal("policy rule update unexpectedly succeeded")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_assessments SET signal_snapshot='{}' WHERE id=$1`, aid); err == nil {
		t.Fatal("snapshot update unexpectedly succeeded")
	}
	// Allowed lifecycle column still updates (execution linkage).
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_assessments SET execution_link='x' WHERE id=$1`, aid); err != nil {
		t.Fatalf("execution_link update should be allowed: %v", err)
	}
}

func TestPhase16DevicesAndMFASessionMeta(t *testing.T) {
	h := newHarness(t)
	// Login sets paysplit_device cookie (enrollment) when none presented.
	st, resp, hdr := h.do("POST", "/v1/auth/login", map[string]any{"email": "p16-dev@example.com", "password": testPassword}, "", map[string]string{})
	_ = st
	_ = resp
	// Register first (login above fails for unknown user by design).
	token, _, userID := h.registerAndLogin("p16-dev@example.com")
	_ = token
	uid := uuid.MustParse(userID)
	st, _, hdr = h.do("POST", "/v1/auth/login", map[string]any{"email": "p16-dev@example.com", "password": testPassword}, "", map[string]string{"User-Agent": "p16-test-agent"})
	if st != http.StatusOK {
		t.Fatalf("login status=%d", st)
	}
	if !strings.Contains(strings.Join(hdr.Values("Set-Cookie"), ";"), "paysplit_device=") {
		t.Fatalf("login did not set device cookie: %v", hdr.Values("Set-Cookie"))
	}
	if n := h.count(`SELECT COUNT(*) FROM recognized_devices WHERE user_id=$1 AND revoked_at IS NULL`, uid); n < 1 {
		t.Fatalf("enrolled devices=%d want >=1", n)
	}
	// Explicit enrollment + revoke via API.
	st, resp, hdr = h.do("POST", "/v1/devices", map[string]any{"label": "laptop"}, token, map[string]string{})
	if st != http.StatusCreated {
		t.Fatalf("enroll device status=%d resp=%v", st, resp)
	}
	devID := resp["data"].(map[string]any)["id"].(string)
	st, resp, _ = h.do("GET", "/v1/devices", nil, token, map[string]string{})
	if st != http.StatusOK {
		t.Fatalf("list devices status=%d", st)
	}
	st, _, _ = h.do("DELETE", "/v1/devices/"+devID, nil, token, map[string]string{})
	if st != http.StatusOK {
		t.Fatalf("revoke device status=%d", st)
	}
	var revoked bool
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT revoked_at IS NOT NULL FROM recognized_devices WHERE id=$1`, devID).Scan(&revoked)
	if !revoked {
		t.Fatal("device not revoked")
	}
	_ = hdr
}

func TestPhase16MFASessionRecordsUAIP(t *testing.T) {
	h := newHarness(t)
	email := "p16-mfaua@example.com"
	access, _ := h.registerAndLoginTokens(t, email)
	uid := h.phase11UserID(t, email)
	cipher := p16Cipher(t, h)
	st, resp, _ := h.do("POST", "/v1/auth/mfa/enroll-totp", map[string]any{"label": "Phone", "current_password": testPassword}, access, map[string]string{})
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("enroll status=%d resp=%v", st, resp)
	}
	data := resp["data"].(map[string]any)
	fidStr := data["factor_id"].(string)
	fid := uuid.MustParse(fidStr)
	secret := p15Secret(t, h.db, cipher, uid, fid)
	st, _, _ = h.do("POST", "/v1/auth/mfa/enroll-totp/verify", map[string]any{"factor_id": fidStr, "code": p15Code(t, secret, time.Now())}, access, map[string]string{})
	if st != http.StatusOK {
		t.Fatalf("activate status=%d", st)
	}
	st, resp, _ = h.do("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", map[string]string{"User-Agent": "p16-mfa-agent"})
	if st != http.StatusOK {
		t.Fatalf("login status=%d resp=%v", st, resp)
	}
	preauth := resp["data"].(map[string]any)["challenge"].(string)
	nextCode := p15Code(t, secret, time.Now().Add(30*time.Second))
	st, resp, _ = h.do("POST", "/v1/auth/mfa/login/complete-totp", map[string]any{"challenge": preauth, "factor_id": fidStr, "code": nextCode}, "", map[string]string{"User-Agent": "p16-mfa-agent"})
	if st != http.StatusOK {
		t.Fatalf("complete status=%d resp=%v", st, resp)
	}
	var ua string
	var ipStr string
	err := h.db.Pool.QueryRow(h.ctx, `SELECT user_agent, ip::text FROM auth_refresh_tokens
		WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, uid).Scan(&ua, &ipStr)
	if err != nil {
		t.Fatal(err)
	}
	if ua != "p16-mfa-agent" {
		t.Fatalf("MFA-session UA=%q want p16-mfa-agent (Phase 16 backfill)", ua)
	}
}

// Genuine 00025 -> 00026 upgrade: pre-existing beneficiaries, wallets,
// payouts and audit history survive; beneficiary versioning backfills
// version 1 from created_at with an empty (lazy-bound) digest; the
// dev-observe policy is seeded active. Migration is idempotent.
func TestPhase16Migration00025To00026(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, subsetFS(t, 25)); err != nil {
		t.Fatalf("migrate to 25: %v", err)
	}
	var userID, benID uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, kyc_tier, kyc_status) VALUES ('p16-upg@example.com','x',2,'verified') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO beneficiaries (user_id, name, bank_code, bank_name, account_number, account_name, recipient_code, status)
		VALUES ($1,'Mother','058','Test Bank','0123456789','Mother Test','RCPT_1','active') RETURNING id`, userID).Scan(&benID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance) VALUES ($1,'collection',777000,0)`, userID); err != nil {
		t.Fatal(err)
	}
	// Upgrade twice (idempotent re-run).
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to 26: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate 26: %v", err)
	}
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("version=%d err=%v want 31", v, err)
	}
	var bal int64
	if err := db.Pool.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE user_id=$1 AND type='collection'`, userID).Scan(&bal); err != nil || bal != 777000 {
		t.Fatalf("balance=%d err=%v want 777000 preserved", bal, err)
	}
	var ver int
	var digest string
	var fsEq bool
	if err := db.Pool.QueryRow(ctx, `SELECT destination_version, destination_digest, first_seen_at = created_at FROM beneficiaries WHERE id=$1`, benID).Scan(&ver, &digest, &fsEq); err != nil {
		t.Fatal(err)
	}
	if ver != 1 || digest != "" || !fsEq {
		t.Fatalf("backfill version=%d digest=%q first_seen_eq=%v want 1/''/true", ver, digest, fsEq)
	}
	var activeName, activeMode string
	if err := db.Pool.QueryRow(ctx, `SELECT name, mode FROM risk_policies WHERE active`).Scan(&activeName, &activeMode); err != nil {
		t.Fatal(err)
	}
	if activeName != "dev-observe-v1" || activeMode != "observe" {
		t.Fatalf("seeded policy=%s/%s want dev-observe-v1/observe", activeName, activeMode)
	}
	var riskPerms int
	_ = db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM permissions WHERE name IN ('risk:review','risk:policy:read','risk:policy:propose','risk:policy:decide')`).Scan(&riskPerms)
	if riskPerms != 4 {
		t.Fatalf("risk permissions=%d want 4", riskPerms)
	}
}

// Restricted-role probes against the REAL provisioning script: the API
// role cannot weaken active policy thresholds/mode, activate a policy
// directly, delete decision evidence, or rewrite reservation amounts;
// the worker role cannot touch devices, reviews, or policies.
func TestPhase16RestrictedRoleProbes(t *testing.T) {
	binDir := pgClientBinDir(t)
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	script := filepath.Join("..", "scripts", "postgres_roles.sql")
	psql := "psql"
	if binDir != "" {
		psql = filepath.Join(binDir, "psql")
	}
	apply := exec.Command(psql, dsn,
		"-v", "app_password=app-test-secret",
		"-v", "worker_password=worker-test-secret",
		"-v", "readonly_password=readonly-test-secret",
		"-v", "migrator_password=migrator-test-secret",
		"-v", "ON_ERROR_STOP=1", "-q", "-f", script)
	apply.Env = pgClientEnv(binDir)
	if out, err := apply.CombinedOutput(); err != nil {
		t.Fatalf("apply postgres_roles.sql: %v\n%s", err, out)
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
	workerPool := connectAs("paysplit_worker", "worker-test-secret")

	// Victim rows owned by the DB owner.
	var userID, assessmentID, reservationID uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ('p16-restr@example.com','x') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO risk_assessments (operation_type, operation_instance, user_id, canonical_digest, decision, effective_decision, expires_at)
		VALUES ('payout_create','p16-restr-1',$1,'digest1','ALLOW_SUBJECT_TO_POLICY','ALLOW_SUBJECT_TO_POLICY', now()+interval '1 hour') RETURNING id`, userID).Scan(&assessmentID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO velocity_reservations (user_id, scope_key, operation_instance, amount_kobo, expires_at)
		VALUES ($1,'user_total:x','p16-restr-1',1000, now()+interval '1 hour') RETURNING id`, userID).Scan(&reservationID); err != nil {
		t.Fatal(err)
	}
	mustFail := func(label string, pool *pgxpool.Pool, q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err == nil {
			t.Fatalf("%s: unexpectedly succeeded", label)
		}
	}
	mustFail("app weaken rule threshold", appPool, `UPDATE risk_policy_rules SET threshold_kobo=1`)
	mustFail("app weaken policy mode", appPool, `UPDATE risk_policies SET mode='disabled' WHERE active`)
	mustFail("app direct-activate policy", appPool, `INSERT INTO risk_policies (version,name,mode,active) VALUES (999,'test-x','enforce',true)`)
	mustFail("app delete assessment", appPool, `DELETE FROM risk_assessments WHERE id=$1`, assessmentID)
	mustFail("app forge ALLOW->BLOCK decision", appPool, `UPDATE risk_assessments SET decision='BLOCK' WHERE id=$1`, assessmentID)
	mustFail("app rewrite reservation amount", appPool, `UPDATE velocity_reservations SET amount_kobo=0 WHERE id=$1`, reservationID)
	// Hardening (§E): direct INSERT on risk_reviews is revoked; the
	// definer function is the only write path. A compromised caller
	// can still invoke the function with fabricated inputs (R-51
	// residual, retained in the register) — but cannot bypass its
	// expiry/self-review/BLOCK/permission/assurance checks.
	mustFail("app direct review insert", appPool, `INSERT INTO risk_reviews (assessment_id, reviewer_id, decision) VALUES ($1,$2,'approved')`, assessmentID, userID)
	mustFail("app direct policy activation update", appPool, `UPDATE risk_policies SET active=true WHERE name='dev-observe-v1'`)
	mustFail("app definer self-review", appPool, `SELECT record_risk_review($1,$2,NULL,'approved','x')`, assessmentID, userID)
	_ = os.Stdout
	mustFail("app extend assessment expiry", appPool, `UPDATE risk_assessments SET expires_at=now()+interval '1 day' WHERE id=$1`, assessmentID)
	// Consume the reservation as owner, then resurrection must fail.
	if _, err := db.Pool.Exec(ctx, `UPDATE velocity_reservations SET state='consumed' WHERE id=$1`, reservationID); err != nil {
		t.Fatal(err)
	}
	mustFail("app resurrect consumed reservation", appPool, `UPDATE velocity_reservations SET state='reserved' WHERE id=$1`, reservationID)
	mustFail("worker modify auth sessions", workerPool, `UPDATE auth_sessions SET revoked_at=now() WHERE user_id=$1`, userID)
	mustFail("worker activate policy", workerPool, `UPDATE risk_policies SET active=false WHERE active`)
	// Definer ownership/search_path pinning (owner-visible metadata).
	var prosecdef bool
	var proconfig string
	if err := db.Pool.QueryRow(ctx, `SELECT prosecdef, COALESCE(array_to_string(proconfig,','),'') FROM pg_proc WHERE proname='record_risk_review'`).Scan(&prosecdef, &proconfig); err != nil {
		t.Fatal(err)
	}
	if !prosecdef || !strings.Contains(proconfig, "search_path=public") {
		t.Fatalf("record_risk_review prosecdef=%v proconfig=%q want definer+pinned search_path", prosecdef, proconfig)
	}
	// Phase 17: webhook evidence immutability (00029 trigger).
	var webhookID uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256, payload, status, signature_kid)
		VALUES ('paystack','evt-restr','charge.success','hashorig','{}'::jsonb,'processed','whk_test1') RETURNING id`).Scan(&webhookID); err != nil {
		t.Fatal(err)
	}
	mustFail("app alter webhook payload hash", appPool, `UPDATE webhook_events SET payload_sha256='forged' WHERE id=$1`, webhookID)
	mustFail("app alter webhook signature kid", appPool, `UPDATE webhook_events SET signature_kid='forged' WHERE id=$1`, webhookID)
	mustFail("app delete webhook evidence", appPool, `DELETE FROM webhook_events WHERE id=$1`, webhookID)
	mustFail("worker delete webhook evidence", workerPool, `DELETE FROM webhook_events WHERE id=$1`, webhookID)
	mustFail("worker read devices", workerPool, `SELECT * FROM recognized_devices LIMIT 1`)
	mustFail("worker insert policy", workerPool, `INSERT INTO risk_policies (version,name,mode,active) VALUES (998,'test-y','observe',false)`)
	mustFail("worker insert review", workerPool, `INSERT INTO risk_reviews (assessment_id, reviewer_id, decision) VALUES ($1,$2,'approved')`, assessmentID, userID)
	mustFail("worker delete assessment", workerPool, `DELETE FROM risk_assessments WHERE id=$1`, assessmentID)
}
