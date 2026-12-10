package tests

import (
	"bytes"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Phase 10C.4 lifecycle tests: manual selection, failure restore/retry,
// ambiguous-reserved, verified/unverified reversals, activation report.

func (h *harness) findDepositID(t *testing.T, ref string) string {
	t.Helper()
	return salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference=$1`, ref)
}

func (h *harness) apiPost(t *testing.T, path, token string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	status, resp, _ := h.do("POST", path, body, token, headers)
	return status, resp
}

// L1: manual explicit deposit + profile selection with mixed balances.
func TestSalaryIdLifecycle_ManualSelection(t *testing.T) {
	h := newHarness(t)
	email := "life-select@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})

	// Employer deposit confirmed WITH source creation.
	h.sendDepositWithSender("life_emp_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "life_emp_ref") // confirms without source
	empDepID := h.findDepositID(t, "life_emp_ref")
	// Reclassify path already eligible; create source explicitly via API on
	// a second employer deposit instead:
	h.sendDepositWithSender("life_emp2_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for July")
	h.drainJobs()
	emp2ID := h.findDepositID(t, "life_emp2_ref")
	st, resp := h.apiPost(t, "/v1/salary-deposits/"+emp2ID+"/confirm-salary", token,
		map[string]any{"create_payroll_source": true, "display_name": "Employer", "narration_pattern": "salary"}, nil)
	if st != http.StatusOK {
		t.Fatalf("confirm+source status=%d resp=%v", st, resp)
	}
	srcID := salaryQueryString(t, h, `SELECT payroll_source_id::text FROM salary_deposits WHERE provider_reference='life_emp2_ref'`)
	if srcID == "" {
		t.Fatal("payroll_source_id empty after confirm-with-source")
	}
	h.drainJobs()
	// Friend deposit (unconfirmed, ₦500k).
	h.sendDepositWithSender("life_friend_ref", 50_000_000, email, "Friend Person", "058", "0099887766", "Gift")
	h.drainJobs()
	ident, unconf, _ := h.balancesOf(t, userID)
	// Both employer deposits distributed (savings 10% each = ₦100k moved... in kobo:
	// each ₦500k deposit: savings ₦50k = 5,000,000) -> identified consumed 10,000,000.
	if ident != 90_000_000 || unconf != 50_000_000 {
		t.Fatalf("provenance ident=%d unconf=%d, want 90000000/50000000", ident, unconf)
	}

	// Explicit profile selection: manual ₦500k from employer profile only.
	savingsBefore := h.walletBalance(userID, "savings")
	st, resp = h.apiPost(t, "/v1/splits/execute", token, map[string]any{
		"amount_kobo": 50_000_000, "payroll_source_id": srcID,
	}, map[string]string{"Idempotency-Key": "life-profile-1"})
	if st != http.StatusAccepted {
		t.Fatalf("profile execute status=%d resp=%v", st, resp)
	}
	ident, unconf, _ = h.balancesOf(t, userID)
	if ident != 85_000_000 || unconf != 50_000_000 {
		t.Fatalf("after profile manual ident=%d unconf=%d, want 85000000/50000000 (friend untouched)", ident, unconf)
	}
	if got := h.walletBalance(userID, "savings") - savingsBefore; got != 5_000_000 {
		t.Fatalf("savings delta=%d, want 5000000", got)
	}

	// Explicit deposit selection from the friend (unconfirmed) deposit:
	// consumption must come from its unconfirmed bucket only.
	friendDepID := h.findDepositID(t, "life_friend_ref")
	st, resp = h.apiPost(t, "/v1/splits/execute", token, map[string]any{
		"amount_kobo": 50_000_000, "salary_deposit_id": friendDepID,
	}, map[string]string{"Idempotency-Key": "life-deposit-1"})
	if st != http.StatusAccepted {
		t.Fatalf("deposit execute status=%d resp=%v", st, resp)
	}
	ident, unconf, _ = h.balancesOf(t, userID)
	if ident != 85_000_000 || unconf != 45_000_000 {
		t.Fatalf("after deposit manual ident=%d unconf=%d, want 85000000/45000000", ident, unconf)
	}

	// Boundary: selecting the friend deposit for more than its remaining
	// provenance must fail closed with no state change. Use a 100% savings
	// rule would change moved amounts; instead select with amount whose
	// moved savings portion still fits — so use a fresh user for the
	// boundary: execute amount 60M selecting friend dep (moved 10% = 6M ≤ 45M
	// remaining) would succeed; boundary is exercised in L-boundary below
	// via a dedicated 100%-savings setup.
	h.reconcileOK(t, userID)
	_ = empDepID
}

// L1b: selection boundary — moved amount exceeding selected deposit fails.
func TestSalaryIdLifecycle_ManualSelectionBoundary(t *testing.T) {
	h := newHarness(t)
	email := "life-boundary@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	// 100% savings rule: moved == execute amount.
	h.createRule(token, map[string]any{"name": "AllSavings", "type": "savings", "percentage_bps": 10000, "priority": 10})
	h.sendDepositWithSender("life_small_ref", 10_000_000, email, "Friend Person", "058", "0099887766", "Gift")
	h.drainJobs() // held awaiting, provenance unconfirmed 10M
	depID := h.findDepositID(t, "life_small_ref")
	st, _ := h.apiPost(t, "/v1/splits/execute", token, map[string]any{
		"amount_kobo": 20_000_000, "salary_deposit_id": depID,
	}, map[string]string{"Idempotency-Key": "life-boundary-1"})
	// Wallet balance is only ₦100k total, so this also fails wallet check;
	// either way it must NOT execute or consume provenance.
	if st == http.StatusAccepted {
		t.Fatalf("boundary execute unexpectedly accepted")
	}
	if got := h.walletBalance(userID, "savings"); got != 0 {
		t.Fatalf("savings=%d, want 0 (rejected)", got)
	}
	ident, unconf, _ := h.balancesOf(t, userID)
	if ident != 0 || unconf != 10_000_000 {
		t.Fatalf("provenance ident=%d unconf=%d, want 0/10000000 unchanged", ident, unconf)
	}
	h.reconcileOK(t, userID)
}

// L2: payout terminal failure restores original provenance; retry
// re-consumes exactly once.
func TestSalaryIdLifecycle_FailureRestoreAndRetry(t *testing.T) {
	h := newHarness(t)
	email := "life-fail@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID, "priority": 10})
	h.paystack.failNextTransfer()
	h.sendDepositWithSender("life_fail_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "life_fail_ref")
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status='failed'`); n != 1 {
		t.Fatalf("failed payouts=%d, want 1", n)
	}
	ident, _, _ := h.balancesOf(t, userID)
	if ident != 50_000_000 {
		t.Fatalf("identified after failure restore=%d, want 50000000 (fully restored)", ident)
	}
	payoutID := salaryQueryString(t, h, `SELECT id::text FROM payouts LIMIT 1`)
	retryIntent := h.p14ApproveFor(t, token, "payout.retry.highrisk", payoutID, "life-retry-intent-1")
	st, resp := h.apiPost(t, "/v1/payouts/"+payoutID+"/retry", token, map[string]any{"approval_intent_id": retryIntent},
		map[string]string{"Idempotency-Key": "life-retry-1"})
	if st != http.StatusAccepted {
		t.Fatalf("retry status=%d resp=%v", st, resp)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status='success'`); n != 1 {
		t.Fatalf("successful payouts=%d, want 1", n)
	}
	ident, _, _ = h.balancesOf(t, userID)
	if ident != 40_000_000 {
		t.Fatalf("identified after retry success=%d, want 40000000 (10M re-consumed once)", ident)
	}
	h.reconcileOK(t, userID)
}

// L3: ambiguous payout stays reserved (provenance consumed), late success settles once.
func TestSalaryIdLifecycle_AmbiguousStaysReserved(t *testing.T) {
	h := newHarness(t)
	email := "life-amb@example.com"
	_, userID := setupPayoutCase(t, h, email)
	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerify()
	h.sendDepositWithSender("life_amb_ref", 20_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "life_amb_ref")
	h.drainJobs()
	payoutID, reference := h.payoutRow()
	_ = payoutID
	if n := h.count(`SELECT COUNT(*) FROM payment_intents WHERE state='unknown'`); n != 1 {
		t.Fatalf("unknown intents=%d, want 1", n)
	}
	ident, _, _ := h.balancesOf(t, userID)
	if ident != 10_000_000 {
		t.Fatalf("identified=%d, want 10000000 (20M ident - 10M reserved-consumed)", ident)
	}
	// Late success webhook settles; provenance stays consumed (no restore).
	h.sendWebhook(map[string]any{
		"event": "transfer.success",
		"data":  map[string]any{"id": 11, "reference": reference, "status": "success"},
	})
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status='success'`); n != 1 {
		t.Fatalf("successful payouts=%d, want 1", n)
	}
	ident, _, _ = h.balancesOf(t, userID)
	if ident != 10_000_000 {
		t.Fatalf("identified after settle=%d, want 10000000 (unchanged)", ident)
	}
	h.reconcileOK(t, userID)
}

// L4: verified reversal before and after distribution; duplicate reversal idempotent.
func TestSalaryIdLifecycle_VerifiedReversals(t *testing.T) {
	h := newHarness(t)
	email := "life-rev@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})

	// Case 1: reversal lands BEFORE the deposit job distributes (confirmed
	// but not yet drained through the process job is racy; instead confirm,
	// drain to held-distributed state is case 2 — here reverse a fresh
	// confirmed deposit whose process job has not run yet).
	h.sendDepositWithSender("life_rev1_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='life_rev1_ref'`) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("runonce: %v", err)
		}
	}
	h.confirmAwaitingDeposits(userID)
	dep1 := h.findDepositID(t, "life_rev1_ref")
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(dep1), 50_000_000); err != nil {
		t.Fatalf("verified reversal 1: %v", err)
	}
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection=%d, want 0 (reversal debit, never re-credited)", got)
	}
	if cls := h.classificationOf(t, "life_rev1_ref"); cls != "held_reversed" {
		t.Fatalf("classification=%s, want held_reversed", cls)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='incoming_deposit_reversed'`); n != 1 {
		t.Fatalf("reversal incidents=%d, want 1", n)
	}
	// Duplicate reversal is a no-op.
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(dep1), 50_000_000); err != nil {
		t.Fatalf("duplicate reversal: %v", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection after duplicate reversal=%d, want 0", got)
	}

	// Case 2: reversal AFTER distribution (savings moved ₦50k, remainder
	// ₦450k in collection): wallet debits available 45M, deficit 5M.
	h.sendDepositWithSender("life_rev2_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for July")
	h.recordAndConfirmDeposit(userID, "life_rev2_ref")
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != 45_000_000 {
		t.Fatalf("collection pre-reversal=%d, want 45000000", got)
	}
	dep2 := h.findDepositID(t, "life_rev2_ref")
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(dep2), 50_000_000); err != nil {
		t.Fatalf("verified reversal 2: %v", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection post-reversal=%d, want 0", got)
	}
	_, _, deficit := h.balancesOf(t, userID)
	if deficit != 5_000_000 {
		t.Fatalf("deficit=%d, want 5000000 (consumed savings portion)", deficit)
	}
	// Automation suspended while deficit stands: a fresh confirmed deposit
	// allocates covering the deficit first (net identified = 50M-5M).
	h.sendDepositWithSender("life_rev3_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for August")
	h.recordAndConfirmDeposit(userID, "life_rev3_ref")
	h.drainJobs()
	ident, _, deficit := h.balancesOf(t, userID)
	if deficit != 0 {
		t.Fatalf("deficit after cover=%d, want 0", deficit)
	}
	// identified: rev2 remainder was debited, rev3 allocated 50M-5M cover=45M,
	// distribution of rev3 moved savings 5M -> 40M.
	if ident != 40_000_000 {
		t.Fatalf("identified=%d, want 40000000", ident)
	}
	h.reconcileOK(t, userID)
	_ = token
}

// L5: unverified reversal-like webhook creates incident, debits nothing.
func TestSalaryIdLifecycle_UnverifiedReversalIncidentOnly(t *testing.T) {
	h := newHarness(t)
	email := "life-unver@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(userToken(t, h, email), map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("life_unver_ref", 10_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.drainJobs()
	before := h.walletBalance(userID, "collection")
	h.sendWebhook(map[string]any{
		"event": "charge.reversed",
		"data":  map[string]any{"id": 21, "reference": "life_unver_ref", "amount": 10_000_000, "status": "reversed"},
	})
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='unverified_reversal_evidence'`); n != 1 {
		t.Fatalf("unverified incidents=%d, want 1", n)
	}
	if got := h.walletBalance(userID, "collection"); got != before {
		t.Fatalf("collection changed by unverified evidence: %d -> %d", before, got)
	}
	h.reconcileOK(t, userID)
}

func userToken(t *testing.T, h *harness, email string) string {
	t.Helper()
	token, _ := h.login(email)
	return token
}

// L6: concurrent manual executions cannot overspend provenance.
func TestSalaryIdLifecycle_ConcurrentManualExecutions(t *testing.T) {
	h := newHarness(t)
	email := "life-conc@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("life_conc_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "life_conc_ref")
	h.drainJobs()
	// Identified after webhook distribution: 50M - 5M moved = 45M.
	client := &http.Client{Timeout: 10 * time.Second}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := []byte(`{"amount_kobo":10000000}`)
			req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/splits/execute", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Idempotency-Key", "life-conc-"+string(rune('a'+i)))
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("concurrent manual %d: %v", i, err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusAccepted {
				t.Errorf("concurrent manual %d status=%d, want 202", i, resp.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	h.drainJobs()
	// 4 manuals × ₦100k executed, savings leg (₦10k... in kobo 1,000,000) each:
	// total moved = 4,000,000 from identified.
	ident, _, _ := h.balancesOf(t, userID)
	if ident != 41_000_000 {
		t.Fatalf("identified=%d, want 41000000 (45M - 4x1M moved)", ident)
	}
	h.reconcileOK(t, userID)
}

// L7: activation reconciliation reports drift without adjusting anything.
func TestSalaryIdLifecycle_ActivationReport(t *testing.T) {
	h := newHarness(t)
	email := "life-act@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("life_act_ref", 20_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "life_act_ref")
	h.drainJobs()

	// Drift user: wallet balance with no provenance backing (historical).
	drift := salaryQueryString(t, h, `INSERT INTO users (email, password_hash, first_name, last_name)
		VALUES ('life-drift@example.com','x','D','R') RETURNING id::text`)
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance)
		VALUES ($1,'collection',777,100)`, drift); err != nil {
		t.Fatalf("seed drift wallet: %v", err)
	}

	report, err := h.app.SalaryID.ActivationReport(h.ctx, h.db.Pool)
	if err != nil {
		t.Fatalf("activation report: %v", err)
	}
	foundMine, foundDrift := false, false
	for _, r := range report {
		switch r.UserID.String() {
		case userID:
			foundMine = true
			if r.HasDrift || !r.ProvenanceBalanced || r.CoverageGapKobo != 0 {
				t.Fatalf("healthy user flagged drift: %+v", r)
			}
		case drift:
			foundDrift = true
			if !r.HasDrift || r.CoverageGapKobo != -777 {
				t.Fatalf("drift user report: %+v, want drift gap -777", r)
			}
		}
	}
	if !foundMine || !foundDrift {
		t.Fatalf("report missing users: mine=%v drift=%v", foundMine, foundDrift)
	}
	// Read-only: drift wallet unchanged.
	if got := h.walletBalance(drift, "collection"); got != 777 {
		t.Fatalf("drift wallet changed by report: %d", got)
	}
}
