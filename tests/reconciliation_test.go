package tests

import (
	"testing"
	"time"
)

// A salary deposit whose webhook was never delivered is discovered by listing
// Paystack transactions, verified and credited exactly once.
func TestMissedDepositWebhookIsReconciled(t *testing.T) {
	h := newHarness(t)
	email := "missed@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 5_000_000, "beneficiary_id": benID})
	customerCode := h.collectionCustomerCode(token, userID)

	// The money arrives at the provider but the webhook is lost.
	h.paystack.addCollectionTransaction("missed_ref", customerCode, "9999999999", 10_000_000)

	n, err := h.app.Payout.ReconcileDeposits(h.ctx, 100)
	if err != nil || n != 1 {
		t.Fatalf("reconcile = %d, %v", n, err)
	}
	h.confirmAwaitingDeposits(userID)
	h.drainJobs()

	if c := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'missed_ref'`); c != 1 {
		t.Fatalf("deposits = %d", c)
	}
	if c := h.count(`SELECT COUNT(*) FROM split_executions`); c != 1 {
		t.Fatalf("executions = %d", c)
	}
	if got := h.walletBalance(userID, "collection"); got != 5_000_000 {
		t.Fatalf("collection = %d, want 5000000 (after 5M payout reserve)", got)
	}
	h.requireLedgerBalanced()
}

// Re-running reconciliation after a restart replays the cursor window but must
// never credit the same deposit twice.
func TestDuplicateDepositDiscoveryDuringReconciliation(t *testing.T) {
	h := newHarness(t)
	email := "dup-disc@example.com"
	token, _, userID := h.registerAndLogin(email)
	customerCode := h.collectionCustomerCode(token, userID)
	h.paystack.addCollectionTransaction("dup_disc_ref", customerCode, "9999999999", 7_000_000)

	if n, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil || n != 1 {
		t.Fatalf("first reconcile = %d, %v", n, err)
	}
	// Simulate a restart that loses the cursor.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE reconciliation_cursors SET cursor = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if n, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil || n != 0 {
		t.Fatalf("second reconcile = %d, %v", n, err)
	}
	h.drainJobs()
	if c := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'dup_disc_ref'`); c != 1 {
		t.Fatalf("deposits = %d", c)
	}
	if got := h.walletBalance(userID, "collection"); got != 7_000_000 {
		t.Fatalf("collection = %d (double credit?)", got)
	}
	h.requireLedgerBalanced()
}

// The reconciliation cursor and run history survive restarts.
func TestReconciliationCursorPersisted(t *testing.T) {
	h := newHarness(t)
	if _, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil {
		t.Fatal(err)
	}
	var cursor time.Time
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT cursor FROM reconciliation_cursors WHERE name = 'paystack_deposits'`).Scan(&cursor); err != nil {
		t.Fatalf("cursor not persisted: %v", err)
	}
	if cursor.IsZero() {
		t.Fatal("cursor is zero")
	}
	var status string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status FROM reconciliation_runs WHERE kind = 'deposits' ORDER BY started_at DESC LIMIT 1`).Scan(&status); err != nil {
		t.Fatalf("run not persisted: %v", err)
	}
	if status != "completed" {
		t.Fatalf("run status = %s", status)
	}
}

// An ordinary card payment belonging to the same customer must never be
// treated as a salary deposit or trigger salary splitting.
func TestUnrelatedCustomerTransactionIsNotCredited(t *testing.T) {
	h := newHarness(t)
	email := "card-payer@example.com"
	token, _, userID := h.registerAndLogin(email)
	customerCode := h.collectionCustomerCode(token, userID)
	h.paystack.addCardTransaction("card_payment_ref", customerCode, 15_000_000)

	if n, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil || n != 0 {
		t.Fatalf("reconcile = %d, %v", n, err)
	}
	h.drainJobs()
	if c := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'card_payment_ref'`); c != 0 {
		t.Fatalf("card payment was recorded as salary deposit")
	}
	if c := h.count(`SELECT COUNT(*) FROM split_executions`); c != 0 {
		t.Fatalf("card payment triggered split execution")
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d, want 0", got)
	}
	h.requireLedgerBalanced()
}

// A dedicated-account transfer into someone else's account must not be
// credited to this customer either.
func TestDedicatedTransferToOtherAccountIsNotCredited(t *testing.T) {
	h := newHarness(t)
	email := "wrong-account@example.com"
	token, _, userID := h.registerAndLogin(email)
	customerCode := h.collectionCustomerCode(token, userID)
	h.paystack.addCollectionTransaction("other_account_ref", customerCode, "1111111111", 12_000_000)

	if n, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil || n != 0 {
		t.Fatalf("reconcile = %d, %v", n, err)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d, want 0", got)
	}
	if c := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind = 'unmatched_deposit'`); c != 1 {
		t.Fatalf("discrepancies = %d", c)
	}
}

// A charge webhook with a non-DVA authorization channel must not trigger
// salary splitting, even for a known customer email.
func TestUnrelatedWebhookChannelDoesNotSplit(t *testing.T) {
	h := newHarness(t)
	email := "card-webhook@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.sendWebhook(map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 77, "reference": "card_webhook_ref", "amount": 8_000_000, "status": "success",
			"paid_at":       time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": email},
			"authorization": map[string]any{"channel": "card", "card_type": "visa"},
		},
	})
	h.drainJobs()

	if c := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'card_webhook_ref'`); c != 0 {
		t.Fatal("card webhook was recorded as salary deposit")
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d, want 0", got)
	}
	if c := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind = 'non_salary_payment'`); c != 1 {
		t.Fatalf("discrepancies = %d", c)
	}
	h.requireLedgerBalanced()
}

// A dedicated-account webhook whose receiver is not this customer's account
// must not be credited.
func TestDedicatedWebhookToOtherAccountDoesNotSplit(t *testing.T) {
	h := newHarness(t)
	email := "other-va@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.collectionCustomerCode(token, userID)
	h.sendWebhook(map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 78, "reference": "other_va_ref", "amount": 9_000_000, "status": "success",
			"paid_at":  time.Now().UTC().Format(time.RFC3339),
			"customer": map[string]any{"email": email},
			"authorization": map[string]any{
				"channel": "dedicated_nuban", "receiver_bank_account_number": "2222222222",
			},
		},
	})
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d, want 0", got)
	}
	if c := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind = 'unmatched_deposit'`); c != 1 {
		t.Fatalf("discrepancies = %d", c)
	}
}

// A genuine dedicated-account webhook for the customer's own account still
// credits and splits normally.
func TestDedicatedWebhookToOwnAccountSplits(t *testing.T) {
	h := newHarness(t)
	email := "own-va@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.collectionCustomerCode(token, userID)
	// Phase 17: dedicated-channel deposits now require independent
	// transaction verification when a verifier is configured; seed
	// the provider-side transaction this webhook describes.
	h.paystack.seedCollectionTransaction("own_va_ref", 6_000_000, "9999999999")
	h.sendWebhook(map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 79, "reference": "own_va_ref", "amount": 6_000_000, "status": "success",
			"paid_at":  time.Now().UTC().Format(time.RFC3339),
			"customer": map[string]any{"email": email},
			"authorization": map[string]any{
				"channel": "dedicated_nuban", "receiver_bank_account_number": "9999999999",
			},
		},
	})
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != 6_000_000 {
		t.Fatalf("collection = %d, want 6000000", got)
	}
	h.requireLedgerBalanced()
}

// A listed transaction that cannot be attributed to a collection account is
// recorded as a persistent, deduplicated discrepancy and never credited.
func TestUnmatchedDepositCreatesDiscrepancy(t *testing.T) {
	h := newHarness(t)
	h.paystack.addCollectionTransaction("orphan_ref", "CUS_unknown", "0000000000", 9_000_000)
	for i := 0; i < 2; i++ {
		if _, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind = 'unmatched_deposit'`); n != 1 {
		t.Fatalf("discrepancies = %d (want 1, deduplicated)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'orphan_ref'`); n != 0 {
		t.Fatal("unmatched deposit was credited")
	}
}

// An admin can review and resolve a discrepancy; the action is audited and no
// ledger entries are created or modified.
func TestAdminDiscrepancyReview(t *testing.T) {
	h := newHarness(t)
	h.paystack.addCollectionTransaction("review_ref", "CUS_unknown", "0000000000", 1_000_000)
	if _, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM financial_discrepancies LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	before := h.count(`SELECT COUNT(*) FROM ledger_entries`)

	email := "admin2@example.com"
	_, _, userID := h.registerAndLogin(email)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role = 'admin' WHERE id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	token, _ := h.login(email)
	h.expect("GET", "/v1/admin/discrepancies", nil, token, 200)
	h.expect("POST", "/v1/admin/discrepancies/"+id+"/resolve", map[string]any{
		"status": "acknowledged", "resolution": "contacting provider support",
	}, token, 200)

	if n := h.count(`SELECT COUNT(*) FROM discrepancy_events WHERE discrepancy_id = $1`, id); n != 1 {
		t.Fatalf("discrepancy events = %d", n)
	}
	if after := h.count(`SELECT COUNT(*) FROM ledger_entries`); after != before {
		t.Fatalf("ledger entries changed: %d -> %d", before, after)
	}
}
