package tests

import (
	"context"
	"errors"
	"testing"

	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/google/uuid"
)

// setupPayoutCase registers a tier-3 user with a 10,000,000 kobo payout rule and
// funds the collection wallet with 20,000,000 kobo.
func setupPayoutCase(t *testing.T, h *harness, email string) (token, userID string) {
	t.Helper()
	token, _, userID = h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})
	return token, userID
}

func (h *harness) payoutRow() (id, reference string) {
	h.t.Helper()
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id, reference FROM payouts ORDER BY created_at DESC LIMIT 1`).Scan(&id, &reference); err != nil {
		h.t.Fatalf("payout row: %v", err)
	}
	return id, reference
}

// The provider executes the transfer but the HTTP response is lost. The
// client must verify instead of failing the payout, and must settle exactly
// once with no duplicate transfer.
func TestProviderSuccessWithDroppedResponseSettlesOnce(t *testing.T) {
	h := newHarness(t)
	email := "timeout-success@example.com"
	_, userID := setupPayoutCase(t, h, email)

	h.paystack.succeedThenDropNextTransfer()
	h.sendDeposit("timeout_success_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "timeout_success_ref")
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("successful payouts = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection balance = %d, want 10000000", got)
	}
	if calls := h.paystack.transferCallCount(); calls != 1 {
		t.Fatalf("transfer calls = %d, want 1 (duplicate transfer?)", calls)
	}
	h.requireLedgerBalanced()
}

// The provider executes the transfer but both the initiation response and the
// verification are lost. The intent must become unknown, the funds must stay
// reserved, retry must be refused, and reconciliation must settle it later
// without a second transfer.
func TestAmbiguousOutcomeKeepsFundsReservedUntilVerified(t *testing.T) {
	h := newHarness(t)
	email := "ambiguous@example.com"
	_, userID := setupPayoutCase(t, h, email)

	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerify()
	h.sendDeposit("ambiguous_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "ambiguous_ref")
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payment_intents WHERE state = 'unknown'`); n != 1 {
		t.Fatalf("unknown intents = %d", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'processing'`); n != 1 {
		t.Fatalf("processing payouts = %d", n)
	}
	// Reserved funds must not be returned on an ambiguous outcome.
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection balance = %d, want 10000000 (funds must stay reserved)", got)
	}

	payoutID, _ := h.payoutRow()
	uid, _ := uuid.Parse(userID)
	pid, _ := uuid.Parse(payoutID)
	if _, err := h.app.Payout.RetryPayout(context.Background(), uid, pid); !errors.Is(err, payout.ErrPayoutNotRetryable) {
		t.Fatalf("retry on unknown outcome = %v, want ErrPayoutNotRetryable", err)
	}

	// First reconciliation attempt cannot reach the provider: state and funds
	// must not change.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes'`); err != nil {
		t.Fatal(err)
	}
	h.paystack.dropNextVerify()
	if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM payment_intents WHERE state = 'unknown'`); n != 1 {
		t.Fatalf("unknown after failed lookup = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection after failed lookup = %d", got)
	}

	// Second reconciliation gets the authoritative success.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("successful payouts after reconcile = %d", n)
	}
	if calls := h.paystack.transferCallCount(); calls != 1 {
		t.Fatalf("transfer calls = %d, want 1", calls)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection after reconcile = %d", got)
	}
	h.requireLedgerBalanced()
}

// A late success webhook for an unknown intent must settle it exactly once.
func TestLateSuccessWebhookAfterUnknownSettlesOnce(t *testing.T) {
	h := newHarness(t)
	email := "late-unknown@example.com"
	_, userID := setupPayoutCase(t, h, email)

	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerify()
	h.sendDeposit("late_unknown_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "late_unknown_ref")
	h.drainJobs()
	_, reference := h.payoutRow()

	h.sendWebhook(map[string]any{
		"event": "transfer.success",
		"data":  map[string]any{"id": 1, "reference": reference, "status": "success"},
	})
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("successful payouts = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d", got)
	}
	if calls := h.paystack.transferCallCount(); calls != 1 {
		t.Fatalf("transfer calls = %d, want 1", calls)
	}
	h.requireLedgerBalanced()
}

// A late success webhook after an authoritative failure must never re-credit:
// the reservation was already released. It must be recorded for manual review.
func TestLateSuccessWebhookAfterFailureDoesNotRecredit(t *testing.T) {
	h := newHarness(t)
	email := "late-failed@example.com"
	_, userID := setupPayoutCase(t, h, email)

	h.paystack.failNextTransfer()
	h.sendDeposit("late_failed_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "late_failed_ref")
	h.drainJobs()
	_, reference := h.payoutRow()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'failed'`); n != 1 {
		t.Fatalf("failed payouts = %d", n)
	}
	h.sendWebhook(map[string]any{
		"event": "transfer.success",
		"data":  map[string]any{"id": 1, "reference": reference, "status": "success"},
	})
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'failed'`); n != 1 {
		t.Fatalf("late success changed payout state")
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want 20000000 (no re-credit)", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM payment_intent_events WHERE detail LIKE '%late provider success%'`); n == 0 {
		t.Fatal("late success was not recorded for manual review")
	}
	h.requireLedgerBalanced()
}

// Concurrent workers must submit the transfer exactly once.
func TestConcurrentProcessPayoutSubmitsOnce(t *testing.T) {
	h := newHarness(t)
	email := "concurrent-submit@example.com"
	_, userID := setupPayoutCase(t, h, email)

	h.sendDeposit("concurrent_submit_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "concurrent_submit_ref")
	// Run setup jobs (webhook, deposit) until the payout job is queued, without
	// executing it so the payout is still pending.
	for i := 0; i < 5; i++ {
		if h.count(`SELECT COUNT(*) FROM jobs WHERE type = 'process_payout' AND status = 'queued'`) == 1 {
			break
		}
		if worked, err := h.runner.RunOnce(h.ctx); err != nil || !worked {
			t.Fatalf("setup job: worked=%v err=%v", worked, err)
		}
	}
	payoutID, _ := h.payoutRow()
	pid, _ := uuid.Parse(payoutID)

	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { results <- h.app.Payout.ProcessPayout(context.Background(), pid) }()
	}
	for i := 0; i < 2; i++ {
		if err := <-results; err != nil {
			t.Fatalf("process payout: %v", err)
		}
	}
	h.drainJobs()

	if calls := h.paystack.transferCallCount(); calls != 1 {
		t.Fatalf("transfer calls = %d, want 1", calls)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("successful payouts = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d", got)
	}
	h.requireLedgerBalanced()
}
