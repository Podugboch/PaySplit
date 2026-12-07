package tests

import (
	"context"
	"net/http"
	"testing"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Phase 10C.5 operational tests: suspension flag, drift gate, periodic
// reversal verification, notification dedupe, admin visibility.

func TestSalaryIdOps_GlobalSuspensionHoldsAutomaticButNotManual(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.AutoDistributionSuspended = true })
	email := "ops-suspend@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("ops_suspend_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "ops_suspend_ref")
	h.drainJobs()
	// Credited + eligible, but automatic distribution suspended.
	if cls := h.classificationOf(t, "ops_suspend_ref"); cls != "salary_eligible" {
		t.Fatalf("classification=%s, want salary_eligible", cls)
	}
	if got := h.walletBalance(userID, "collection"); got != 50_000_000 {
		t.Fatalf("collection=%d, want 50000000 (crediting preserved)", got)
	}
	if got := h.walletBalance(userID, "savings"); got != 0 {
		t.Fatalf("savings=%d, want 0 (suspended)", got)
	}
	// Manual execution still works while suspended (owner override).
	st, resp := h.apiPost(t, "/v1/splits/execute", token, map[string]any{"amount_kobo": 50_000_000},
		map[string]string{"Idempotency-Key": "ops-suspend-manual"})
	if st != http.StatusAccepted {
		t.Fatalf("manual under suspension status=%d resp=%v", st, resp)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings after manual=%d, want 5000000", got)
	}
	h.reconcileOK(t, userID)
}

func TestSalaryIdOps_DriftSuspendsAutomaticUntilFixed(t *testing.T) {
	h := newHarness(t)
	email := "ops-drift@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("ops_drift_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='ops_drift_ref'`) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("runonce: %v", err)
		}
	}
	h.confirmAwaitingDeposits(userID)
	// Tamper the counter: provenance no longer reconciles.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE user_provenance_balances
		SET identified_unconsumed_kobo = identified_unconsumed_kobo + 777 WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions under drift=%d, want 0 (suspended)", n)
	}
	if got := h.walletBalance(userID, "savings"); got != 0 {
		t.Fatalf("savings=%d, want 0 under drift suspension", got)
	}
	// Fix the counter; re-drive distributes exactly once.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE user_provenance_balances
		SET identified_unconsumed_kobo = identified_unconsumed_kobo - 777 WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	depID := h.findDepositID(t, "ops_drift_ref")
	if err := h.app.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("re-drive after drift fix: %v", err)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings after fix=%d, want 5000000", got)
	}
	h.reconcileOK(t, userID)
}

func TestSalaryIdOps_PeriodicReversalVerification(t *testing.T) {
	h := newHarness(t)
	email := "ops-rev@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("ops_rev_ref", 20_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "ops_rev_ref")
	h.drainJobs()
	// Distributed: savings ₦20k moved = 2,000,000; collection 18,000,000.
	if got := h.walletBalance(userID, "collection"); got != 18_000_000 {
		t.Fatalf("collection pre-reversal=%d, want 18000000 (executions=%d cls=%s rules=%d)",
			got, h.count(`SELECT COUNT(*) FROM split_executions`),
			h.classificationOf(t, "ops_rev_ref"),
			h.count(`SELECT COUNT(*) FROM split_rules WHERE user_id=$1 AND is_active`, userID))
	}
	// Provider now reports the verified transaction as reversed.
	h.paystack.mu.Lock()
	h.paystack.transactions["ops_rev_ref"]["status"] = "reversed"
	h.paystack.mu.Unlock()

	checked, reversed, err := h.app.Payout.VerifyDepositReversals(context.Background(), 10)
	if err != nil {
		t.Fatalf("verify reversals: %v", err)
	}
	if checked < 1 || reversed != 1 {
		t.Fatalf("checked=%d reversed=%d, want >=1/1", checked, reversed)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection post-reversal=%d, want 0", got)
	}
	_, _, deficit := h.balancesOf(t, userID)
	if deficit != 2_000_000 {
		t.Fatalf("deficit=%d, want 2000000 (consumed savings portion)", deficit)
	}
	if cls := h.classificationOf(t, "ops_rev_ref"); cls != "held_reversed" {
		t.Fatalf("classification=%s, want held_reversed", cls)
	}
	// Second pass: already reversed, no double debit.
	if _, reversed2, err := h.app.Payout.VerifyDepositReversals(context.Background(), 10); err != nil || reversed2 != 0 {
		t.Fatalf("second pass reversed=%d err=%v, want 0/nil", reversed2, err)
	}
	h.reconcileOK(t, userID)
	_ = token
}

func TestSalaryIdOps_NotificationDedupeAndConfirmNotice(t *testing.T) {
	h := newHarness(t)
	email := "ops-notif@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	uid := uuid.MustParse(userID)
	u := &user.User{ID: uid, Email: email, FirstName: "Ada"}
	for i := 0; i < 3; i++ {
		if err := h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return h.app.Notifications.EnqueuePayoutResultDeduped(h.ctx, tx, u, 100,
				"deposit x", "held", "held reason", "held:test-dep")
		}); err != nil {
			t.Fatalf("deduped enqueue %d: %v", i, err)
		}
	}
	if n := h.count(`SELECT COUNT(*) FROM notifications WHERE dedupe_key='held:test-dep'`); n != 1 {
		t.Fatalf("deduped notifications=%d, want 1", n)
	}

	// Confirmation emits exactly one salary_confirmed notification.
	h.sendDepositWithSender("ops_notif_ref", 10_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='ops_notif_ref'`) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("runonce: %v", err)
		}
	}
	depID := h.findDepositID(t, "ops_notif_ref")
	h.expect("POST", "/v1/salary-deposits/"+depID+"/confirm-salary", map[string]any{}, token, http.StatusOK)
	h.expect("POST", "/v1/salary-deposits/"+depID+"/confirm-salary", map[string]any{}, token, http.StatusOK)
	if n := h.count(`SELECT COUNT(*) FROM notifications WHERE dedupe_key=$1`, "confirmed:"+depID); n != 1 {
		t.Fatalf("confirmation notifications=%d, want 1 (deduped)", n)
	}
}

func TestSalaryIdOps_AdminStatusEndpoint(t *testing.T) {
	h := newHarness(t)
	email := "ops-admin@example.com"
	token, _, userID := h.registerAndLogin(email)
	// Non-admin forbidden.
	status, resp, _ := h.do("GET", "/v1/admin/salary-identification/status", nil, token, nil)
	if status != http.StatusForbidden {
		t.Fatalf("non-admin status=%d resp=%v, want 403", status, resp)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	adminToken, _ := h.login(email)
	status, resp, _ = h.do("GET", "/v1/admin/salary-identification/status", nil, adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin status=%d resp=%v, want 200", status, resp)
	}
	data := resp["data"].(map[string]any)
	if _, ok := data["drift_users"]; !ok {
		t.Fatalf("admin status missing drift_users: %v", data)
	}
	// Admin health carries the salary section (counts only).
	status, resp, _ = h.do("GET", "/v1/admin/health", nil, adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin health status=%d", status)
	}
	sal := resp["data"].(map[string]any)["salary_identification"].(map[string]any)
	if _, ok := sal["deposits_by_classification"]; !ok {
		t.Fatalf("health missing salary deposits_by_classification: %v", sal)
	}
	if _, ok := sal["sender_key_configured"]; !ok {
		t.Fatalf("health missing sender_key_configured: %v", sal)
	}
}
