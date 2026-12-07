package tests

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// Phase 10C.3 gate tests: automatic distribution requires salary
// eligibility; provenance is consumed atomically with distribution.

func (h *harness) balancesOf(t *testing.T, userID string) (ident, unconf, deficit int64) {
	t.Helper()
	b, err := h.app.SalaryID.GetBalances(h.ctx, h.db.Pool, uuid.MustParse(userID))
	if err != nil {
		t.Fatalf("balances: %v", err)
	}
	return b.IdentifiedUnconsumed, b.UnconfirmedUnconsumed, b.Deficit
}

func (h *harness) confirmDeposit(t *testing.T, token, ref string) {
	t.Helper()
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference=$1`, ref)
	h.expect("POST", "/v1/salary-deposits/"+depID+"/confirm-salary", map[string]any{}, token, http.StatusOK)
}

// G1: the original friend-transfer scenario, end to end under the gate.
func TestSalaryIdGate_FriendThenEmployerLifecycle(t *testing.T) {
	h := newHarness(t)
	email := "gate-friend@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID, "priority": 10})
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 20})

	// Friend's ₦500,000 with misleading narration: credited, held, NOT split.
	h.sendDepositWithSender("gate_friend_ref", 50_000_000, email, "Friend Person", "058", "0011223344", "Salary for June")
	h.drainJobs()
	if cls := h.classificationOf(t, "gate_friend_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("friend classification=%s, want awaiting_confirmation", cls)
	}
	if got := h.walletBalance(userID, "savings"); got != 0 {
		t.Fatalf("savings=%d, want 0 (held)", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts`); n != 0 {
		t.Fatalf("payouts=%d, want 0 (held)", n)
	}
	if ident, unconf, _ := h.balancesOf(t, userID); ident != 0 || unconf != 50_000_000 {
		t.Fatalf("provenance ident=%d unconf=%d, want 0/50000000", ident, unconf)
	}

	// Owner recognises it is actually a gift: confirm non-salary. It stays
	// spendable only manually; automation must never touch it.
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='gate_friend_ref'`)
	h.expect("POST", "/v1/salary-deposits/"+depID+"/confirm-non-salary", map[string]any{}, token, http.StatusOK)

	// Real salary arrives: held until confirmed, then distributes once.
	h.sendDepositWithSender("gate_employer_ref", 50_000_000, email, "ACME LTD", "058", "0099887766", "Salary for June")
	h.drainJobs()
	if got := h.walletBalance(userID, "savings"); got != 0 {
		t.Fatalf("savings before employer confirm=%d, want 0", got)
	}
	h.confirmDeposit(t, token, "gate_employer_ref")
	h.drainJobs()
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings after employer confirm=%d, want 5000000", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status='success'`); n != 1 {
		t.Fatalf("successful payouts=%d, want 1", n)
	}
	ident, unconf, _ := h.balancesOf(t, userID)
	if ident != 35_000_000 || unconf != 50_000_000 {
		t.Fatalf("provenance ident=%d unconf=%d, want 35000000/50000000 (employer remainder + friend held)", ident, unconf)
	}
	h.reconcileOK(t, userID)
}

// G2: scheduler skip-and-notify + explicit partial preference.
func TestSalaryIdGate_SchedulerSkipAndPartial(t *testing.T) {
	t.Run("skip_without_confirmed_funds", func(t *testing.T) {
		h := newHarness(t)
		email := "gate-sched-skip@example.com"
		token, _, userID := h.registerAndLogin(email)
		h.setTier(userID, 3)
		h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
		h.sendDepositWithSender("gate_sched_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
		h.drainJobs() // held (awaiting)
		h.expect("POST", "/v1/schedules", map[string]any{
			"frequency": "monthly", "day_of_month": 25, "amount_kobo": 50_000_000,
		}, token, http.StatusCreated)
		if _, err := h.db.Pool.Exec(h.ctx, `UPDATE salary_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
			t.Fatal(err)
		}
		if _, err := h.app.Scheduler.RunDue(h.ctx, 10); err != nil {
			t.Fatalf("RunDue: %v", err)
		}
		h.drainJobs()
		if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE source='scheduled'`); n != 0 {
			t.Fatalf("scheduled executions=%d, want 0 (skipped, unconfirmed never supplemented)", n)
		}
		if got := h.walletBalance(userID, "savings"); got != 0 {
			t.Fatalf("savings=%d, want 0", got)
		}
		h.reconcileOK(t, userID)
	})

	t.Run("partial_only_with_explicit_preference", func(t *testing.T) {
		h := newHarness(t)
		email := "gate-sched-partial@example.com"
		token, _, userID := h.registerAndLogin(email)
		h.setTier(userID, 3)
		h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
		h.sendDepositWithSender("gate_partial_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
		// Confirm before draining the deposit job (identified = ₦500k).
		h.recordAndConfirmDeposit(userID, "gate_partial_ref")
		// Schedule asks ₦600k but only ₦500k identified, partial allowed.
		h.expect("POST", "/v1/schedules", map[string]any{
			"frequency": "monthly", "day_of_month": 25, "amount_kobo": 60_000_000,
			"allow_partial_distribution": true,
		}, token, http.StatusCreated)
		if _, err := h.db.Pool.Exec(h.ctx, `UPDATE salary_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
			t.Fatal(err)
		}
		if _, err := h.app.Scheduler.RunDue(h.ctx, 10); err != nil {
			t.Fatalf("RunDue: %v", err)
		}
		h.drainJobs()
		if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE source='scheduled'`); n != 1 {
			t.Fatalf("scheduled executions=%d, want 1 (partial with preference)", n)
		}
		// Scheduled split of ₦500k: savings 10% = ₦50k. The webhook
		// re-drive then distributes the deposit remainder provenance-
		// correctly (no double spend): total savings = 10% of (50M
		// scheduled-consumed portion's split) + 10% of remainder.
		savings := h.walletBalance(userID, "savings")
		if savings <= 0 {
			t.Fatalf("savings=%d, want >0 after partial scheduled + re-drive", savings)
		}
		h.reconcileOK(t, userID)
	})
}

// G3: manual general execution consumes unconfirmed first; later
// confirmation allocates only the unconsumed remainder.
func TestSalaryIdGate_ManualConsumesUnconfirmedFirst(t *testing.T) {
	h := newHarness(t)
	email := "gate-manual@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("gate_manual_ref", 50_000_000, email, "Friend Person", "058", "0011223344", "Gift")
	h.drainJobs() // held awaiting
	if ident, unconf, _ := h.balancesOf(t, userID); ident != 0 || unconf != 50_000_000 {
		t.Fatalf("pre-manual provenance ident=%d unconf=%d", ident, unconf)
	}
	// Manual execute ₦500k: savings leg moves ₦50k, consumed from unconfirmed.
	status, resp, _ := h.do("POST", "/v1/splits/execute", map[string]any{"amount_kobo": 50_000_000}, token,
		map[string]string{"Idempotency-Key": "gate-manual-1"})
	if status != http.StatusAccepted {
		t.Fatalf("manual execute status=%d resp=%v", status, resp)
	}
	ident, unconf, _ := h.balancesOf(t, userID)
	if ident != 0 || unconf != 45_000_000 {
		t.Fatalf("post-manual provenance ident=%d unconf=%d, want 0/45000000", ident, unconf)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings=%d, want 5000000", got)
	}
	// Owner now confirms the deposit as salary: only the unconsumed
	// ₦450k allocates; re-drive distributes that remainder.
	h.confirmDeposit(t, token, "gate_manual_ref")
	h.drainJobs()
	ident, unconf, _ = h.balancesOf(t, userID)
	if unconf != 0 {
		t.Fatalf("unconf=%d, want 0 after confirm of remainder", unconf)
	}
	// Remainder split: 10% savings of ₦450k = ₦45k more; consumed from identified.
	if ident != 40_500_000 {
		t.Fatalf("identified=%d, want 40500000 (45000000 - 4500000 moved)", ident)
	}
	if got := h.walletBalance(userID, "savings"); got != 9_500_000 {
		t.Fatalf("savings=%d, want 9500000", got)
	}
	h.reconcileOK(t, userID)
}

// G4: classification delay / out-of-order jobs: process-first holds,
// confirm triggers exactly-once distribution; duplicate process is no-op.
func TestSalaryIdGate_OutOfOrderAndDelayedClassification(t *testing.T) {
	h := newHarness(t)
	email := "gate-ooo@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("gate_ooo_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	// Run only the webhook job so the deposit exists, then run the
	// deposit-processing job DIRECTLY before any confirmation.
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='gate_ooo_ref'`) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("runonce: %v", err)
		}
	}
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='gate_ooo_ref'`)
	if err := h.app.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("direct process (pre-confirm): %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions=%d, want 0 (held)", n)
	}
	// Confirm (enqueues re-drive) then drain: exactly one execution.
	h.confirmDeposit(t, token, "gate_ooo_ref")
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 1 {
		t.Fatalf("executions=%d, want 1", n)
	}
	if err := h.app.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("duplicate process: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 1 {
		t.Fatalf("executions after duplicate=%d, want 1", n)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings=%d, want 5000000", got)
	}
	h.reconcileOK(t, userID)
}

// G5: failed confirmation leaves no partial state (tx rollback).
func TestSalaryIdGate_FailedConfirmRollsBack(t *testing.T) {
	h := newHarness(t)
	email := "gate-rollback@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	// Standard deposit: no sender evidence/fingerprint.
	h.sendDeposit("gate_rollback_ref", 10_000_000, email)
	h.drainJobs()
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='gate_rollback_ref'`)
	status, _, _ := h.do("POST", "/v1/salary-deposits/"+depID+"/confirm-salary",
		map[string]any{"create_payroll_source": true, "display_name": "X"}, token, nil)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("confirm without evidence status=%d, want 422", status)
	}
	if n := h.count(`SELECT COUNT(*) FROM payroll_sources WHERE user_id=$1`, userID); n != 0 {
		t.Fatalf("payroll sources=%d, want 0 (rolled back)", n)
	}
	if cls := h.classificationOf(t, "gate_rollback_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("classification=%s after failed confirm, want awaiting_confirmation", cls)
	}
	h.reconcileOK(t, userID)
}
