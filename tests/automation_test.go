package tests

import (
	"net/http"
	"testing"
)

func TestScheduledSplitRunsOnce(t *testing.T) {
	h := newHarness(t)
	email := "schedule@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.sendDeposit("schedule_funding", 30_000_000, email)
	h.recordAndConfirmDeposit(userID, "schedule_funding")
	h.drainJobs()
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "amount_kobo": 5_000_000})

	h.expect("POST", "/v1/schedules", map[string]any{
		"frequency": "monthly", "day_of_month": 1, "amount_kobo": 10_000_000,
	}, token, http.StatusCreated)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE salary_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}

	n, err := h.app.Scheduler.RunDue(h.ctx, 10)
	if err != nil || n != 1 {
		t.Fatalf("claimed %d, err %v", n, err)
	}
	// The occurrence has advanced, so a second scheduler pass claims nothing.
	n, err = h.app.Scheduler.RunDue(h.ctx, 10)
	if err != nil || n != 0 {
		t.Fatalf("second claim %d, err %v", n, err)
	}
	h.drainJobs()

	if c := h.count(`SELECT COUNT(*) FROM split_executions WHERE source = 'scheduled'`); c != 1 {
		t.Fatalf("scheduled executions = %d", c)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings = %d", got)
	}
	h.requireLedgerBalanced()
}

func TestAdminReconciliationAndAuthorization(t *testing.T) {
	h := newHarness(t)
	email := "admin@example.com"
	_, _, userID := h.registerAndLogin(email)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role = 'admin' WHERE id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	adminToken, _ := h.login(email)
	resp := h.expect("GET", "/v1/admin/ledger/reconciliation", nil, adminToken, http.StatusOK)
	if resp["data"].(map[string]any)["balanced"] != true {
		t.Fatalf("unexpected reconciliation: %v", resp)
	}

	otherToken, _, _ := h.registerAndLogin("not-admin@example.com")
	h.expect("GET", "/v1/admin/ledger/reconciliation", nil, otherToken, http.StatusForbidden)
}

func TestWalletOwnership(t *testing.T) {
	h := newHarness(t)
	token, _, _ := h.registerAndLogin("wallet-owner@example.com")
	wallets := h.expect("GET", "/v1/wallets", nil, token, http.StatusOK)
	walletID := wallets["data"].([]any)[0].(map[string]any)["id"].(string)

	otherToken, _, _ := h.registerAndLogin("wallet-other@example.com")
	h.expect("GET", "/v1/wallets/"+walletID, nil, otherToken, http.StatusNotFound)

	// Unauthenticated access is rejected.
	h.expect("GET", "/v1/wallets", nil, "", http.StatusUnauthorized)
}
