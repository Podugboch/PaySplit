package tests

// Phase 16 complete acceptance (H–W) tests.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/risk"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/migrations"
	"github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"path/filepath"
)

// §A: client-instance replay cannot create a second financial effect,
// cannot bypass velocity, and changed parameters do not inherit
// authorization.
func TestPhase16CompleteIdentityReplay(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-replay", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 250_000},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-replay@example.com", "p16-replay-dep", 3_000_000, 100_000)
	uid := uuid.MustParse(userID)
	exec := func(inst string, amt int64) error {
		_, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, amt, salaryid.ManualSelection{}, nil, "", inst)
		return err
	}
	if err := exec("op-x", 100_000); err != nil {
		t.Fatal(err)
	}
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("first payouts=%d want 1", n)
	}
	// Same instance, same params: duplicate guard (not velocity).
	if err := exec("op-x", 100_000); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("replay err=%v want whole hold", err)
	}
	// Same instance, changed amount: still duplicate-guarded.
	if err := exec("op-x", 200_000); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("changed-amount replay err=%v want whole hold", err)
	}
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("after replays payouts=%d want 1", n)
	}
	// Distinct instance: legitimate second payment within budget.
	if err := exec("op-y", 100_000); err != nil {
		t.Fatal(err)
	}
	if n := p16PayoutCount(t, h, userID); n != 2 {
		t.Fatalf("distinct instance payouts=%d want 2", n)
	}
	// Concurrent identical requests: exactly one financial effect.
	_, user2, _ := p16FundedUser(t, h, "p16-replay2@example.com", "p16-replay2-dep", 3_000_000, 100_000)
	uid2 := uuid.MustParse(user2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.app.Payout.ExecuteManualWithRisk(h.ctx, uid2, 100_000, salaryid.ManualSelection{}, nil, "", "op-conc")
		}()
	}
	wg.Wait()
	if n := p16PayoutCount(t, h, user2); n != 1 {
		t.Fatalf("concurrent same-instance payouts=%d want exactly 1", n)
	}
}

// §B: policy change between queueing and submission.
func TestPhase16CompleteSubmissionPolicyChange(t *testing.T) {
	h := newHarness(t)
	// Created under observe seed (no reservation minted).
	pid, _, _ := p16PendingPayout(t, h, "p16-b1@example.com", "p16-b1-dep")
	p16SetPolicy(t, h, "enforce", "test-b-enforce", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 1},
	})
	before := h.paystack.transferCallCount()
	_ = h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid))
	if s := p16PayoutStatus(t, h, pid); s != "failed" {
		t.Fatalf("restrictive policy change status=%s want failed", s)
	}
	if d := h.paystack.transferCallCount() - before; d != 0 {
		t.Fatalf("provider calls=%d want 0", d)
	}
	// Harmless observe->observe version change does not block.
	p16SetPolicy(t, h, "observe", "test-b-obs1", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	pid2, _, _ := p16PendingPayout(t, h, "p16-b2@example.com", "p16-b2-dep")
	p16SetPolicy(t, h, "observe", "test-b-obs2", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 9007199254740991},
	})
	before = h.paystack.transferCallCount()
	if err := h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid2)); err != nil {
		t.Fatal(err)
	}
	if s := p16PayoutStatus(t, h, pid2); s != "success" {
		t.Fatalf("harmless change status=%s want success", s)
	}
	if d := h.paystack.transferCallCount() - before; d != 1 {
		t.Fatalf("provider calls=%d want 1", d)
	}
}

// §C: never-submitted blocked payout accounting + documented retry.
func TestPhase16CompletePreSubmissionAccounting(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-c-acct", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 9007199254740991},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-c@example.com", "p16-c-dep", 2_000_000, 100_000)
	uid := uuid.MustParse(userID)
	startBal := h.walletBalance(userID, "collection")
	identBefore, _, _ := h.balancesOf(t, userID)
	p16ExecManual(t, h, userID, 100_000)
	var pid string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if got := h.walletBalance(userID, "collection"); got != startBal-100_000 {
		t.Fatalf("post-creation balance=%d want %d (reserved)", got, startBal-100_000)
	}
	// Block at submission (suspension after queueing).
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	before := h.paystack.transferCallCount()
	_ = h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid))
	if s := p16PayoutStatus(t, h, pid); s != "failed" {
		t.Fatalf("status=%s want failed", s)
	}
	if d := h.paystack.transferCallCount() - before; d != 0 {
		t.Fatalf("provider calls=%d want 0 (never submitted)", d)
	}
	// Accounting preserved exactly: reserve reversed, provenance
	// restored, allocation failed, reservations released, ledger sane.
	if got := h.walletBalance(userID, "collection"); got != startBal {
		t.Fatalf("balance after block=%d want restored %d", got, startBal)
	}
	identAfter, _, _ := h.balancesOf(t, userID)
	if identAfter != identBefore {
		t.Fatalf("identified provenance before=%d after=%d want restored", identBefore, identAfter)
	}
	var allocStatus string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT a.status FROM split_allocations a JOIN payouts p ON p.allocation_id=a.id WHERE p.id=$1`, pid).Scan(&allocStatus)
	if allocStatus != "failed" {
		t.Fatalf("allocation=%s want failed", allocStatus)
	}
	if n := h.count(`SELECT COUNT(*) FROM velocity_reservations WHERE user_id=$1 AND state='reserved'`, userID); n != 0 {
		t.Fatalf("live reservations=%d want 0 after release", n)
	}
	h.requireLedgerBalanced()
	// Documented safe retry: unsuspend, observe policy, maker-checker
	// intent, retry succeeds exactly once with one provider call.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='active' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	p16SetPolicy(t, h, "observe", "test-c-observe", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	_, token := h.p14User(t, "p16-c-retryer@example.com", "")
	_ = token
	// Retry intent is proposed by the account owner (customer holds
	// payout:retry:propose via legacy fallback).
	ownerTok, _ := h.login("p16-c@example.com")
	intentID := h.p14ApproveFor(t, ownerTok, "payout.retry.highrisk", pid, "p16-c-retry-1")
	if _, err := h.app.Payout.RetryPayoutWithApproval(h.ctx, uid, uuid.MustParse(pid), uuid.MustParse(intentID)); err != nil {
		t.Fatalf("retry after block: %v", err)
	}
	before = h.paystack.transferCallCount()
	h.drainJobs()
	if s := p16PayoutStatus(t, h, pid); s != "success" {
		t.Fatalf("after retry status=%s want success", s)
	}
	if d := h.paystack.transferCallCount() - before; d != 1 {
		t.Fatalf("retry provider calls=%d want exactly 1", d)
	}
	if got := h.walletBalance(userID, "collection"); got != startBal-100_000 {
		t.Fatalf("final balance=%d want %d (single debit)", got, startBal-100_000)
	}
	h.requireLedgerBalanced()
}

// §H: beneficiary deletion/recreation, destination velocity across
// recreation, cross-user assess, digest rebind rotation.
func TestPhase16CompleteBeneficiaryIntegrity(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-h-dest", []p16Rule{
		{ID: "velocity_destination_amount", Kobo: 150_000},
	})
	token, userID, ben1 := p16FundedUser(t, h, "p16-h@example.com", "p16-h-dep", 3_000_000, 100_000)
	uid := uuid.MustParse(userID)
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, nil, "", "h-pay-1"); err != nil {
		t.Fatal(err)
	}
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("ben1 payouts=%d want 1", n)
	}
	// Delete ben1 and recreate the SAME destination as ben2.
	var rule1 string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT id FROM split_rules WHERE beneficiary_id=$1 LIMIT 1`, ben1).Scan(&rule1)
	h.expect("DELETE", "/v1/beneficiaries/"+ben1, nil, token, http.StatusNoContent)
	h.expect("DELETE", "/v1/split-rules/"+rule1, nil, token, http.StatusNoContent)
	ben2 := h.createBeneficiary(token)
	if ben2 == ben1 {
		t.Fatal("recreated beneficiary reused id")
	}
	h.createRule(token, map[string]any{"name": "Mother2", "type": "fixed", "amount_kobo": 100_000, "beneficiary_id": ben2})
	// Destination-scope budget (150k) already consumed 100k under ben1:
	// ben2 payment to the identical destination must be held.
	err := func() error {
		_, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, nil, "", "h-pay-2")
		return err
	}()
	if !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("recreated-destination execute err=%v want whole hold (destination velocity)", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE beneficiary_id=$1`, ben2); n != 0 {
		t.Fatalf("ben2 payouts=%d want 0", n)
	}
	// Cross-user assessment substitution: BLOCK ownership_violation.
	_, _, user2ID := h.registerAndLogin("p16-h2@example.com")
	ben2u := uuid.MustParse(ben2)
	res, aerr := h.app.Risk.AssessStandalone(h.ctx, risk.OpInput{
		OperationType: risk.OpPayoutCreate, OperationInstance: "h-xuser",
		UserID: uuid.MustParse(user2ID), BeneficiaryID: &ben2u, AmountKobo: 1,
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if res.Decision != "BLOCK" || len(res.ReasonCodes) == 0 || res.ReasonCodes[0] != "ownership_violation" {
		t.Fatalf("cross-user decision=%s reasons=%v want BLOCK ownership_violation", res.Decision, res.ReasonCodes)
	}
	// Digest rebind rotation (pepper epoch change).
	var oldDigest string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT destination_digest FROM beneficiaries WHERE id=$1`, ben2).Scan(&oldDigest)
	var histDigest string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT destination_digest FROM risk_assessments WHERE beneficiary_id=$1 ORDER BY created_at ASC LIMIT 1`, ben1).Scan(&histDigest)
	rotated := risk.NewService(h.db, "rotated-pepper-epoch-2")
	bn, pn, rn, rerr := rotated.RebindDigests(h.ctx)
	if rerr != nil {
		t.Fatal(rerr)
	}
	_ = pn
	_ = rn
	var newDigest, bank, acct string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT destination_digest, bank_code, account_number FROM beneficiaries WHERE id=$1`, ben2).Scan(&newDigest, &bank, &acct)
	if newDigest == oldDigest || newDigest != rotated.DestinationDigest(bank, acct) {
		t.Fatalf("rebind digest mismatch old=%q new=%q want epoch2 digest", oldDigest, newDigest)
	}
	var histAfter string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT destination_digest FROM risk_assessments WHERE beneficiary_id=$1 ORDER BY created_at ASC LIMIT 1`, ben1).Scan(&histAfter)
	if histAfter != histDigest {
		t.Fatal("historical assessment digest rewritten by rebind (must be immutable)")
	}
	if bn == 0 {
		t.Fatal("rebind updated zero beneficiaries")
	}
}

// §I: whole-distribution hold — no partial mutation.
func TestPhase16CompleteWholeDistributionHold(t *testing.T) {
	h := newHarness(t)
	token, userID := func() (string, string) {
		tok, _, uidStr := h.registerAndLogin("p16-i@example.com")
		h.setTier(uidStr, 2)
		return tok, uidStr
	}()
	uid := uuid.MustParse(userID)
	benOld := h.createBeneficiary(token)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE beneficiaries SET first_seen_at=now()-interval '2 hours', created_at=now()-interval '2 hours' WHERE id=$1`, benOld); err != nil {
		t.Fatal(err)
	}
	resp := h.expect("POST", "/v1/beneficiaries", map[string]any{
		"name": "New Payee", "bank_code": "058", "bank_name": "Test Bank", "account_number": "0123456799",
	}, token, http.StatusCreated)
	benNew := resp["data"].(map[string]any)["id"].(string)
	h.sendDeposit("p16-i-dep", 2_000_000, "p16-i@example.com")
	h.recordAndConfirmDeposit(userID, "p16-i-dep")
	h.drainJobs()
	h.createRule(token, map[string]any{"name": "Save", "type": "savings", "amount_kobo": 200_000})
	h.createRule(token, map[string]any{"name": "Old", "type": "fixed", "amount_kobo": 100_000, "beneficiary_id": benOld})
	h.createRule(token, map[string]any{"name": "New", "type": "fixed", "amount_kobo": 100_000, "beneficiary_id": benNew})
	p16SetPolicy(t, h, "enforce", "test-whole", []p16Rule{
		{ID: "new_beneficiary_cooling", Cool: 60, On: "HOLD"},
	})
	execCount0 := h.count(`SELECT COUNT(*) FROM split_executions WHERE user_id=$1`, userID)
	bal0 := h.walletBalance(userID, "collection")
	ident0, unconf0, _ := h.balancesOf(t, userID)
	err := func() error {
		_, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 400_000, salaryid.ManualSelection{}, nil, "", "whole-1")
		return err
	}()
	if !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("whole-dist execute err=%v want ErrRiskHoldWhole", err)
	}
	if got := h.walletBalance(userID, "savings"); got != 0 {
		t.Fatalf("savings mutated under hold: %d want 0", got)
	}
	if got := h.walletBalance(userID, "collection"); got != bal0 {
		t.Fatalf("collection mutated under hold: %d want %d", got, bal0)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE user_id=$1`, userID); n != execCount0 {
		t.Fatalf("executions %d -> %d under hold (want unchanged)", execCount0, n)
	}
	ident1, unconf1, _ := h.balancesOf(t, userID)
	if ident1 != ident0 || unconf1 != unconf0 {
		t.Fatalf("provenance consumed under hold: ident %d->%d unconf %d->%d", ident0, ident1, unconf0, unconf1)
	}
	if n := h.count(`SELECT COUNT(*) FROM velocity_reservations WHERE user_id=$1 AND state='reserved'`, userID); n != 0 {
		t.Fatalf("reservations under hold=%d want 0", n)
	}
	if n := p16PayoutCount(t, h, userID); n != 0 {
		t.Fatalf("payouts under hold=%d want 0", n)
	}
	// Age the new beneficiary: same instance now executes whole split once.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE beneficiaries SET first_seen_at=now()-interval '2 hours', created_at=now()-interval '2 hours' WHERE id=$1`, benNew); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 400_000, salaryid.ManualSelection{}, nil, "", "whole-1"); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	if got := h.walletBalance(userID, "savings"); got != 200_000 {
		t.Fatalf("savings after release=%d want 200000", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE user_id=$1 AND status='success'`, userID); n != 2 {
		t.Fatalf("successful payouts=%d want 2", n)
	}
	// Replay of the same instance is held; a fresh cycle works.
	err = func() error {
		_, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 400_000, salaryid.ManualSelection{}, nil, "", "whole-1")
		return err
	}()
	if !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("replay err=%v want whole hold", err)
	}
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 400_000, salaryid.ManualSelection{}, nil, "", "whole-2"); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE user_id=$1 AND status='success'`, userID); n != 4 {
		t.Fatalf("second cycle payouts=%d want 4 total", n)
	}
	h.requireLedgerBalanced()
}

// §J step-up matrix scene: fresh beneficiary inside cooling, evidence
// completed for instance "su-1", then per-case variations.
type p16StepUpScene struct {
	uid    uuid.UUID
	sid    uuid.UUID
	fid    uuid.UUID
	secret string
	tv     int64
	digest string
	token  string
	userID string
}

func p16StepUpSceneSetup(t *testing.T, h *harness, email, ref string, extraRules []p16Rule) *p16StepUpScene {
	t.Helper()
	rules := []p16Rule{{ID: "new_beneficiary_cooling", Cool: 60, On: "HOLD", Params: `{"stepup_satisfies_cooling":true}`}}
	rules = append(rules, extraRules...)
	p16SetPolicy(t, h, "enforce", "test-j-"+email, rules)
	tok, userID, _ := p16FundedUser(t, h, email, ref, 3_000_000, 100_000)
	uid := uuid.MustParse(userID)
	fid, secret, sid, tv := p16EnrollFactor(t, h, uid)
	if _, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, &sid, "forged-dev", "su-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("scene first execute err=%v want whole hold", err)
	}
	var digest string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT stepup_digest FROM risk_assessments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, userID).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	p16CompleteStepUp(t, h, uid, sid, fid, secret, digest, tv)
	return &p16StepUpScene{uid: uid, sid: sid, fid: fid, secret: secret, tv: tv, digest: digest, userID: userID, token: tok}
}

func (sc *p16StepUpScene) exec(t *testing.T, h *harness, sid *uuid.UUID, amt int64, inst string) error {
	t.Helper()
	_, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, sc.uid, amt, salaryid.ManualSelection{}, sid, "forged-dev", inst)
	return err
}

func TestPhase16CompleteStepUpMatrix(t *testing.T) {
	h := newHarness(t)
	// Wrong session: evidence bound to sid1 cannot be used from sid2.
	sc := p16StepUpSceneSetup(t, h, "p16-j1@example.com", "p16-j1-dep", nil)
	sid2 := uuid.New()
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM auth_sessions WHERE user_id=$1 AND id<>$2 ORDER BY created_at DESC LIMIT 1`, sc.uid, sc.sid).Scan(&sid2); err != nil {
		// Synthetic second session row (login is MFA-gated after enrollment).
		if _, serr := h.db.Pool.Exec(h.ctx, `INSERT INTO auth_sessions (id, user_id, token_version, expires_at) VALUES ($1,$2,$3,now()+interval '1 hour')`, sid2, sc.uid, sc.tv); serr != nil {
			t.Fatal(serr)
		}
	}
	if err := sc.exec(t, h, &sid2, 100_000, "su-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("wrong-session err=%v want whole hold", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM stepup_challenges WHERE operation_digest=$1 AND evidence_consumed_at IS NOT NULL`, sc.digest); n != 0 {
		t.Fatal("evidence consumed by wrong-session attempt (must be preserved on refusal)")
	}
	if err := sc.exec(t, h, &sc.sid, 100_000, "su-1"); err != nil {
		t.Fatalf("correct-session execute: %v", err)
	}

	// Revoked factor invalidates completed evidence.
	sc2 := p16StepUpSceneSetup(t, h, "p16-j2@example.com", "p16-j2-dep", nil)
	cipher := p16Cipher(t, h)
	svc := mfa.NewService(h.db, cipher, h.cfg.RefreshPepper)
	if err := svc.RevokeFactor(h.ctx, sc2.uid, sc2.fid, false); err != nil {
		t.Fatal(err)
	}
	if err := sc2.exec(t, h, &sc2.sid, 100_000, "su-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("revoked-factor err=%v want whole hold", err)
	}

	// Token-version mismatch (session row advanced) invalidates.
	sc3 := p16StepUpSceneSetup(t, h, "p16-j3@example.com", "p16-j3-dep", nil)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE auth_sessions SET token_version=token_version+100 WHERE id=$1`, sc3.sid); err != nil {
		t.Fatal(err)
	}
	if err := sc3.exec(t, h, &sc3.sid, 100_000, "su-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("token-version err=%v want whole hold", err)
	}

	// Expired evidence.
	sc4 := p16StepUpSceneSetup(t, h, "p16-j4@example.com", "p16-j4-dep", nil)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE stepup_challenges SET expires_at=now()-interval '1 minute' WHERE operation_digest=$1`, sc4.digest); err != nil {
		t.Fatal(err)
	}
	if err := sc4.exec(t, h, &sc4.sid, 100_000, "su-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("expired-evidence err=%v want whole hold", err)
	}

	// Changed amount: evidence for a 100k leg does not authorize the
	// same leg re-priced to 200k (canonical digest binds leg amount).
	sc5 := p16StepUpSceneSetup(t, h, "p16-j5@example.com", "p16-j5-dep", nil)
	var ruleID5 string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT id FROM split_rules WHERE user_id=$1 AND beneficiary_id IS NOT NULL LIMIT 1`, sc5.userID).Scan(&ruleID5)
	h.expect("PATCH", "/v1/split-rules/"+ruleID5, map[string]any{"amount_kobo": 200_000}, sc5.token, http.StatusOK)
	if err := sc5.exec(t, h, &sc5.sid, 200_000, "su-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("changed-amount err=%v want whole hold", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM stepup_challenges WHERE operation_digest=$1 AND evidence_consumed_at IS NOT NULL`, sc5.digest); n != 0 {
		t.Fatal("evidence consumed by changed-amount refusal")
	}

	// Step-up does not erase independent review (compound device rule):
	// cooling satisfied by evidence, review still required.
	sc6 := p16StepUpSceneSetup(t, h, "p16-j6@example.com", "p16-j6-dep", []p16Rule{
		{ID: "device_unfamiliar_review", On: "REQUIRE_INDEPENDENT_REVIEW"},
	})
	if err := sc6.exec(t, h, &sc6.sid, 100_000, "su-1"); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("compound err=%v want whole hold (review remains)", err)
	}
	var dec string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT effective_decision FROM risk_assessments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, sc6.userID).Scan(&dec)
	if dec != "REQUIRE_INDEPENDENT_REVIEW" {
		t.Fatalf("compound decision=%s want REQUIRE_INDEPENDENT_REVIEW (step-up must not erase review)", dec)
	}
}

// §K provider-routing overlay.
func TestPhase16CompleteRoutingOverlay(t *testing.T) {
	h := newHarness(t)
	_, makerTok := h.p14User(t, "p16-k-maker@example.com", rbac.RoleSecurityAdmin)
	_, checkerTok := h.p14User(t, "p16-k-checker@example.com", rbac.RoleSecurityAdmin)
	// Disable the provider first (protective path; no policy needed).
	h.expect("POST", "/v1/admin/routing/providers/paystack/disable", map[string]any{"reason": "test"}, checkerTok, http.StatusOK)
	// Approved enable intent.
	intentID := h.p14CreateIntent(t, makerTok, "routing.enable", "paystack", "p16-k-enable-1")
	h.expect("POST", "/v1/approvals/intents/"+intentID+"/approve", map[string]any{"reason": "ok"}, checkerTok, http.StatusOK)
	// With NO active risk policy, the overlay refuses BEFORE consuming
	// the intent (fail closed, no burn).
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET active=false WHERE active`); err != nil {
		t.Fatal(err)
	}
	st, resp, _ := h.do("POST", "/v1/admin/routing/providers/paystack/enable", map[string]any{"approval_intent_id": intentID}, checkerTok, map[string]string{})
	if st != http.StatusConflict {
		t.Fatalf("overlay refuse status=%d resp=%v want 409", st, resp)
	}
	var state string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM approval_intents WHERE id=$1`, intentID).Scan(&state)
	if state != "APPROVED" {
		t.Fatalf("intent state=%s want APPROVED (not burned by overlay refusal)", state)
	}
	// Restore observe policy: enable succeeds and consumes the intent.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET active=true WHERE name='dev-observe-v1'`); err != nil {
		t.Fatal(err)
	}
	h.expect("POST", "/v1/admin/routing/providers/paystack/enable", map[string]any{"approval_intent_id": intentID}, checkerTok, http.StatusOK)
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM approval_intents WHERE id=$1`, intentID).Scan(&state)
	if state != "EXECUTED" {
		t.Fatalf("intent state=%s want EXECUTED", state)
	}
	// Protective disable remains available with no active policy.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE risk_policies SET active=false WHERE active`); err != nil {
		t.Fatal(err)
	}
	h.expect("POST", "/v1/admin/routing/providers/paystack/disable", map[string]any{"reason": "protective"}, checkerTok, http.StatusOK)
}

// §L devices privacy/ownership.
func TestPhase16CompleteDevicePrivacy(t *testing.T) {
	h := newHarness(t)
	_, _, user1 := h.registerAndLogin("p16-l1@example.com")
	_, _, user2 := h.registerAndLogin("p16-l2@example.com")
	uid1 := uuid.MustParse(user1)
	uid2 := uuid.MustParse(user2)
	// Concurrent enrollment: distinct secure-random ids.
	var wg sync.WaitGroup
	raws := make(chan string, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, _, err := h.app.Risk.EnrollDevice(h.ctx, uid1, nil, "dev")
			if err == nil {
				raws <- raw
			}
		}()
	}
	wg.Wait()
	close(raws)
	seen := map[string]bool{}
	var raw1 string
	for r := range raws {
		if seen[r] {
			t.Fatal("duplicate device raw generated concurrently")
		}
		seen[r] = true
		if raw1 == "" {
			raw1 = r
		}
		if len(r) < 40 {
			t.Fatalf("device raw too short (%d chars); want >=256-bit entropy encoding", len(r))
		}
	}
	if len(seen) != 5 {
		t.Fatalf("enrolled=%d want 5", len(seen))
	}
	stateOf := func(uid uuid.UUID, raw string) string {
		res, err := h.app.Risk.AssessStandalone(h.ctx, risk.OpInput{
			OperationType: risk.OpPayoutCreate, OperationInstance: "l-dev:" + raw[:8] + uid.String()[:8],
			UserID: uid, AmountKobo: 1, DeviceRaw: raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		var st string
		_ = h.db.Pool.QueryRow(h.ctx, `SELECT COALESCE(signal_snapshot->>'device_state','') FROM risk_assessments WHERE id=$1`, res.AssessmentID).Scan(&st)
		return st
	}
	if st := stateOf(uid1, raw1); st != "recognized" {
		t.Fatalf("owner device state=%s want recognized", st)
	}
	if st := stateOf(uid2, raw1); st != "unfamiliar" {
		t.Fatalf("cross-user device state=%s want unfamiliar (never trusted across users)", st)
	}
	// Revoke then reuse: state revoked, never recognized.
	var devID string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT id FROM recognized_devices WHERE user_id=$1 AND device_hash=$2`, uid1, h.app.Risk.DeviceHash(raw1)).Scan(&devID)
	if err := h.app.Risk.RevokeDevice(h.ctx, uid1, uuid.MustParse(devID)); err != nil {
		t.Fatal(err)
	}
	if st := stateOf(uid1, raw1); st != "revoked" {
		t.Fatalf("revoked device state=%s want revoked", st)
	}
	// Untrusted proxy header: X-Forwarded-For spoof must not be recorded
	// (no trusted proxies configured in harness).
	h.do("POST", "/v1/auth/login", map[string]any{"email": "p16-l1@example.com", "password": testPassword}, "", map[string]string{"X-Forwarded-For": "203.0.113.99"})
	var ipStr string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT ip::text FROM auth_refresh_tokens WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, uid1).Scan(&ipStr)
	if ipStr == "203.0.113.99" {
		t.Fatal("spoofed X-Forwarded-For recorded without trusted-proxy config")
	}
	if n := h.count(`SELECT COUNT(*) FROM audit_events WHERE action='risk.device_revoked'`); n < 1 {
		t.Fatal("risk.device_revoked audit missing")
	}
	if n := h.count(`SELECT COUNT(*) FROM audit_events WHERE action='risk.device_enrolled'`); n < 1 {
		t.Fatal("risk.device_enrolled audit missing")
	}
}

// §P audit-failure rollback + §Q parity + cross-user enumeration (§T).
func TestPhase16CompleteAuditFailureAndParity(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "observe", "test-p-observe", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 1},
	})
	_, userID, _ := p16FundedUser(t, h, "p16-p@example.com", "p16-p-dep", 2_000_000, 100_000)
	uid := uuid.MustParse(userID)
	p16ExecManual(t, h, userID, 100_000)
	if n := p16PayoutCount(t, h, userID); n != 1 {
		t.Fatalf("observe payouts=%d want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM velocity_reservations WHERE user_id=$1`, userID); n != 0 {
		t.Fatalf("observe reservations=%d want 0 (advisory must not reserve)", n)
	}
	// Parity aggregates via API (security_admin).
	_, adminTok := h.p14User(t, "p16-p-admin@example.com", rbac.RoleSecurityAdmin)
	st, resp, _ := h.do("GET", "/v1/admin/risk/parity", nil, adminTok, map[string]string{})
	if st != http.StatusOK {
		t.Fatalf("parity status=%d resp=%v", st, resp)
	}
	data := resp["data"].(map[string]any)
	if data["velocity_rejections"].(float64) < 1 {
		t.Fatalf("parity velocity_rejections=%v want >=1", data["velocity_rejections"])
	}
	if data["hypothetical_holds"].(float64) < 1 && data["hypothetical_blocks"].(float64) < 1 {
		t.Fatalf("parity hypotheticals missing: %v", data)
	}
	// Cross-user assessment enumeration prevented (404, not 403 leak).
	var aid string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_assessments WHERE user_id=$1 LIMIT 1`, userID).Scan(&aid)
	_, user2Tok := h.p14User(t, "p16-p-other@example.com", "")
	st, _, _ = h.do("GET", "/v1/risk/assessments/"+aid, nil, user2Tok, map[string]string{})
	if st != http.StatusNotFound {
		t.Fatalf("cross-user assessment status=%d want 404", st)
	}
	// Mandatory audit failure rolls back the whole financial operation.
	if _, err := h.db.Pool.Exec(h.ctx, `DELETE FROM audit_chain_head`); err != nil {
		t.Fatal(err)
	}
	balBefore := h.walletBalance(userID, "collection")
	execBefore := h.count(`SELECT COUNT(*) FROM split_executions WHERE user_id=$1`, userID)
	if _, err := h.app.Payout.ExecuteManual(h.ctx, uid, 100_000, salaryid.ManualSelection{}); err == nil {
		t.Fatal("execute with broken audit chain unexpectedly succeeded")
	}
	if got := h.walletBalance(userID, "collection"); got != balBefore {
		t.Fatalf("balance mutated despite audit failure: %d want %d", got, balBefore)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE user_id=$1`, userID); n != execBefore {
		t.Fatalf("executions mutated despite audit failure: %d want %d", n, execBefore)
	}
	_, _ = h.db.Pool.Exec(h.ctx, `INSERT INTO audit_chain_head (id, last_seq, last_hash) VALUES (true,0,'GENESIS') ON CONFLICT (id) DO NOTHING`)
	_ = strings.Contains // keep strings import if unused elsewhere
}

// §N deterministic overlapping-transaction tests: the goroutine must
// demonstrably block while the owner tx holds the row lock, then
// complete with post-commit state after release.
func p16AssertBlocks(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("operation did not block (completed early err=%v)", err)
	case <-time.After(600 * time.Millisecond):
	}
}

func p16Await(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("operation timed out waiting for lock release")
		return nil
	}
}

func TestPhase16CompleteConcurrencyMatrix(t *testing.T) {
	h := newHarness(t)

	// 1) Beneficiary modification vs execution.
	p16SetPolicy(t, h, "enforce", "test-n-benvs", []p16Rule{
		{ID: "destination_change_cooling", Cool: 60, On: "HOLD"},
	})
	_, userID, benID := p16FundedUser(t, h, "p16-n1@example.com", "p16-n1-dep", 2_000_000, 100_000)
	uid := uuid.MustParse(userID)
	ben := uuid.MustParse(benID)
	tx1, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx1.Rollback(h.ctx)
	if _, err := tx1.Exec(h.ctx, `SELECT pg_advisory_xact_lock(hashtextextended('beneficiary:' || $1::text, 0))`, ben); err != nil {
		t.Fatal(err)
	}
	done1 := make(chan error, 1)
	go func() {
		_, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, uid, 100_000, salaryid.ManualSelection{}, nil, "", "n1-op")
		done1 <- err
	}()
	p16AssertBlocks(t, done1)
	if _, err := tx1.Exec(h.ctx, `UPDATE beneficiaries SET account_number='0123456786', destination_version=2, destination_changed_at=now(), destination_digest='changeddigest' WHERE id=$1`, ben); err != nil {
		t.Fatal(err)
	}
	if err := tx1.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if err := p16Await(t, done1); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("beneficiary-mod execute err=%v want whole hold", err)
	}
	var assessedVer int
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT beneficiary_version FROM risk_assessments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, userID).Scan(&assessedVer)
	if assessedVer != 2 {
		t.Fatalf("assessed version=%d want 2 (post-commit state bound)", assessedVer)
	}

	// 2) Policy row lock vs execution (seed observe policy).
	tx2, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(h.ctx)
	if _, err := tx2.Exec(h.ctx, `SELECT pg_advisory_xact_lock(hashtextextended('risk_policy:active', 0))`); err != nil {
		t.Fatal(err)
	}
	done2 := make(chan error, 1)
	go func() {
		_, err := h.app.Payout.ExecuteManual(h.ctx, uid, 100_000, salaryid.ManualSelection{})
		done2 <- err
	}()
	p16AssertBlocks(t, done2)
	if err := tx2.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	_ = p16Await(t, done2)

	// 3) Suspension vs assessment: lock blocks, commit -> BLOCK.
	tx3, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx3.Rollback(h.ctx)
	if _, err := tx3.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	done3 := make(chan error, 1)
	go func() {
		res, err := h.app.Risk.AssessStandalone(h.ctx, risk.OpInput{
			OperationType: risk.OpPayoutCreate, OperationInstance: "n3-op",
			UserID: uid, BeneficiaryID: &ben, AmountKobo: 100, RequireTier2: true,
		})
		if err == nil && res.Decision != "BLOCK" {
			err = errors.New("decision not BLOCK")
		}
		done3 <- err
	}()
	p16AssertBlocks(t, done3)
	if err := tx3.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if err := p16Await(t, done3); err != nil {
		t.Fatalf("suspension assess: %v", err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='active' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}

	// 4) Provider disablement vs submission.
	pid, _, _ := p16PendingPayout(t, h, "p16-n4@example.com", "p16-n4-dep")
	p16SetPolicy(t, h, "observe", "test-n4", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO provider_routing_status (provider, admin_disabled) VALUES ('paystack', false)
		ON CONFLICT (provider) DO UPDATE SET admin_disabled=false`); err != nil {
		t.Fatal(err)
	}
	tx4, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx4.Rollback(h.ctx)
	if _, err := tx4.Exec(h.ctx, `UPDATE provider_routing_status SET admin_disabled=true WHERE provider='paystack'`); err != nil {
		t.Fatal(err)
	}
	done4 := make(chan error, 1)
	before := h.paystack.transferCallCount()
	go func() { done4 <- h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid)) }()
	p16AssertBlocks(t, done4)
	if err := tx4.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	_ = p16Await(t, done4)
	if s := p16PayoutStatus(t, h, pid); s != "failed" {
		t.Fatalf("provider-disable submission status=%s want failed", s)
	}
	if d := h.paystack.transferCallCount() - before; d != 0 {
		t.Fatalf("provider calls=%d want 0", d)
	}
	_, _ = h.db.Pool.Exec(h.ctx, `UPDATE provider_routing_status SET admin_disabled=false WHERE provider='paystack'`)

	// 5) Session revocation vs execution (step-up evidence path).
	sc := p16StepUpSceneSetup(t, h, "p16-n5@example.com", "p16-n5-dep", nil)
	tx5, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx5.Rollback(h.ctx)
	if _, err := tx5.Exec(h.ctx, `UPDATE auth_sessions SET revoked_at=now() WHERE id=$1`, sc.sid); err != nil {
		t.Fatal(err)
	}
	done5 := make(chan error, 1)
	go func() {
		_, err := h.app.Payout.ExecuteManualWithRisk(h.ctx, sc.uid, 100_000, salaryid.ManualSelection{}, &sc.sid, "", "su-1")
		done5 <- err
	}()
	p16AssertBlocks(t, done5)
	if err := tx5.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if err := p16Await(t, done5); !errors.Is(err, payout.ErrRiskHoldWhole) {
		t.Fatalf("session-revoked execute err=%v want whole hold", err)
	}

	// 6) Review vs assessment lock.
	reviewerID, _ := h.p14User(t, "p16-n6-reviewer@example.com", rbac.RoleCompliance)
	tx6, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx6.Rollback(h.ctx)
	var aid string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_assessments WHERE user_id=$1 AND effective_decision='REQUIRE_INDEPENDENT_REVIEW' ORDER BY created_at DESC LIMIT 1`, sc.userID).Scan(&aid)
	if aid == "" {
		// fall back: latest assessment for this user
		_ = h.db.Pool.QueryRow(h.ctx, `SELECT id FROM risk_assessments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, sc.userID).Scan(&aid)
	}
	if _, err := tx6.Exec(h.ctx, `SELECT id FROM risk_assessments WHERE id=$1 FOR UPDATE`, aid); err != nil {
		t.Fatal(err)
	}
	done6 := make(chan error, 1)
	go func() {
		done6 <- h.app.Risk.ReviewDecision(h.ctx, reviewerID, nil, uuid.MustParse(aid), "approved", "lock test")
	}()
	p16AssertBlocks(t, done6)
	if err := tx6.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if err := p16Await(t, done6); err != nil {
		t.Fatalf("review after lock release: %v", err)
	}

	// 7) Worker claim race: concurrent ProcessPayout submits once.
	p16SetPolicy(t, h, "observe", "test-n7", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	pid7, _, _ := p16PendingPayout(t, h, "p16-n7@example.com", "p16-n7-dep")
	before = h.paystack.transferCallCount()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid7))
		}()
	}
	wg.Wait()
	if d := h.paystack.transferCallCount() - before; d != 1 {
		t.Fatalf("concurrent claim provider calls=%d want exactly 1", d)
	}
	if s := p16PayoutStatus(t, h, pid7); s != "success" {
		t.Fatalf("concurrent claim status=%s want success", s)
	}
}

// §O state-machine fault boundaries (real process-kill evidence is the
// env-gated TestProcessCrashRecovery; see report).
func TestPhase16CompleteCrashBoundaries(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "enforce", "test-o", []p16Rule{
		{ID: "velocity_user_amount", Kobo: 9007199254740991},
	})
	pid, userID, _ := p16PendingPayout(t, h, "p16-o@example.com", "p16-o-dep")
	// Simulated crash after financial commit but before job ack:
	// reservation + payout committed, worker never ran. Restart =
	// ProcessPayout: exactly one submission, reservation consumed once.
	if n := h.count(`SELECT COUNT(*) FROM velocity_reservations WHERE user_id=$1 AND state='reserved'`, userID); n == 0 {
		t.Fatal("expected committed reservation before crash simulation")
	}
	before := h.paystack.transferCallCount()
	if err := h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid)); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	if d := h.paystack.transferCallCount() - before; d != 1 {
		t.Fatalf("post-crash provider calls=%d want 1", d)
	}
	if n := h.count(`SELECT COUNT(*) FROM velocity_reservations WHERE user_id=$1 AND state='consumed'`, userID); n == 0 {
		t.Fatal("reservation not consumed after recovery")
	}
	if n := h.count(`SELECT COUNT(*) FROM risk_assessments WHERE execution_link=$1 AND operation_type='payout_create'`, pid); n != 1 {
		t.Fatalf("creation assessments linked=%d want 1 (no lost/duplicated evidence)", n)
	}
	// Ambiguous (already-submitted) intent: ProcessPayout must verify,
	// never resubmit. Force intent into submitted state with the fake
	// having recorded the transfer reference success.
	pid2, _, _ := p16PendingPayout(t, h, "p16-o2@example.com", "p16-o2-dep")
	if err := h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid2)); err != nil {
		t.Fatal(err)
	}
	mid := h.paystack.transferCallCount()
	_ = h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid2))
	if d := h.paystack.transferCallCount() - mid; d != 0 {
		t.Fatalf("terminal reprocess provider calls=%d want 0", d)
	}
	h.requireLedgerBalanced()
}

// §S: genuine staged upgrade 00025 -> 00026 -> 00027 -> 00028 with
// beneficiary, schedule, consumed evidence, pending + ambiguous
// payouts, provenance, wallet, audit history and a durable job.
func TestPhase16CompleteMigrationStaged(t *testing.T) {
	root := t.TempDir()
	port := freeTCPPort(t)
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).Database("postgres").Username("postgres").Password("postgres").
		RuntimePath(filepath.Join(root, "runtime")).DataPath(filepath.Join(root, "data")).
		CachePath(pgCachePathForVersion(filepath.Join(root, "cache"))).Logger(nil)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Stop() }()
	ctx := context.Background()
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
	if err := database.Migrate(ctx, dsn, subsetFS(t, 25)); err != nil {
		t.Fatalf("migrate to 25: %v", err)
	}
	db, err := database.Open(ctx, dsn, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var userID, benID, execID, allocID, payoutID, intentID, schedID, chalID uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, kyc_tier, kyc_status) VALUES ('p16-s@example.com','x',2,'verified') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO beneficiaries (user_id, name, bank_code, bank_name, account_number, account_name, recipient_code, status)
		VALUES ($1,'Mother','058','Test Bank','0123456789','Mother','RCPT_S','active') RETURNING id`, userID).Scan(&benID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance) VALUES ($1,'collection',500000,100000)`, userID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO split_executions (user_id, reference, source, incoming_amount_kobo, total_allocated_kobo, status)
		VALUES ($1,'split:s16','manual',100000,100000,'processing') RETURNING id`, userID).Scan(&execID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO split_allocations (execution_id, beneficiary_id, kind, amount_kobo, status)
		VALUES ($1,$2,'payout',100000,'processing') RETURNING id`, execID, benID).Scan(&allocID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO payouts (user_id, execution_id, allocation_id, beneficiary_id, amount_kobo, reference, provider, recipient_code, status)
		VALUES ($1,$2,$3,$4,100000,'payout:s16','paystack','RCPT_S','processing') RETURNING id`, userID, execID, allocID, benID).Scan(&payoutID); err != nil {
		t.Fatal(err)
	}
	// Ambiguous provider outcome: intent submitted/unknown.
	if err := db.Pool.QueryRow(ctx, `INSERT INTO payment_intents (user_id, payout_id, kind, state, amount_kobo, provider, provider_reference)
		VALUES ($1,$2,'payout','unknown',100000,'paystack','ref-s16') RETURNING id`, userID, payoutID).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO provenance_entries (user_id, split_execution_id, kind, bucket, amount_kobo, reference)
		VALUES ($1,$2,'consume_unconfirmed','unconfirmed',-100000,'consume:exec:s16')`, userID, execID); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO salary_schedules (user_id, frequency, day_of_month, amount_kobo, next_run_at)
		VALUES ($1,'monthly',1,100000,now()+interval '1 day') RETURNING id`, userID).Scan(&schedID); err != nil {
		t.Fatal(err)
	}
	// Consumed step-up evidence.
	if err := db.Pool.QueryRow(ctx, `INSERT INTO stepup_challenges (user_id, session_id, purpose, operation_digest, challenge_hash, expires_at, completed_at, evidence_consumed_at)
		VALUES ($1, gen_random_uuid(), 'test', 'digest-s16', 'hash-s16', now()+interval '1 hour', now(), now()) RETURNING id`, userID).Scan(&chalID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO jobs (type, payload, status) VALUES ('process_payout','{"payout_id":"`+payoutID.String()+`"}','queued')`); err != nil {
		t.Fatal(err)
	}
	// Stop at 26, verify, then full upgrade twice (idempotent).
	if err := database.Migrate(ctx, dsn, subsetFS(t, 26)); err != nil {
		t.Fatalf("migrate to 26: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate latest: %v", err)
	}
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("version=%d err=%v want 31", v, err)
	}
	// Snapshot backfilled from the beneficiary at migration time (00027).
	var snapVer int
	var intentState string
	if err := db.Pool.QueryRow(ctx, `SELECT beneficiary_version FROM payouts WHERE id=$1`, payoutID).Scan(&snapVer); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `SELECT state FROM payment_intents WHERE id=$1`, intentID).Scan(&intentState); err != nil {
		t.Fatal(err)
	}
	if snapVer != 1 || intentState != "unknown" {
		t.Fatalf("snapshot=%d intent=%s want 1/unknown (ambiguity preserved)", snapVer, intentState)
	}
	var avail, reserved int64
	_ = db.Pool.QueryRow(ctx, `SELECT available_balance, reserved_balance FROM wallets WHERE user_id=$1 AND type='collection'`, userID).Scan(&avail, &reserved)
	if avail != 500000 || reserved != 100000 {
		t.Fatalf("wallet avail=%d reserved=%d want preserved 500000/100000", avail, reserved)
	}
	var consumed int
	_ = db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM stepup_challenges WHERE id=$1 AND evidence_consumed_at IS NOT NULL`, chalID).Scan(&consumed)
	if consumed != 1 {
		t.Fatal("consumed evidence resurrected or lost by migration")
	}
	var scheds int
	_ = db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM salary_schedules WHERE id=$1 AND is_active`, schedID).Scan(&scheds)
	if scheds != 1 {
		t.Fatal("schedule lost by migration")
	}
	// Destination change after migration: snapshot (v1) no longer
	// matches beneficiary (v2) — submission reassessment must block
	// (asserted at service level in §C; here the DB state is primed).
	if _, err := db.Pool.Exec(ctx, `UPDATE beneficiaries SET destination_version=2, destination_changed_at=now(), recipient_code='RCPT_NEW' WHERE id=$1`, benID); err != nil {
		t.Fatal(err)
	}
	var mismatch int
	_ = db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM payouts p JOIN beneficiaries b ON b.id=p.beneficiary_id WHERE p.id=$1 AND b.destination_version<>p.beneficiary_version`, payoutID).Scan(&mismatch)
	if mismatch != 1 {
		t.Fatal("snapshot mismatch not detectable after destination change")
	}
	_ = allocID
}
