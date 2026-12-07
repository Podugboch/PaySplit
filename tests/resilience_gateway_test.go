package tests

import (
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// forceOpen opens a breaker deterministically for downtime simulations.
func (h *harness) forceOpen(op string) {
	threshold := h.cfg.BreakerFailureThreshold
	if threshold <= 0 {
		threshold = 5
	}
	b := h.app.Breakers.For(op)
	for i := 0; i < threshold+1; i++ {
		b.Record(false)
	}
	if b.State() != "open" {
		h.t.Fatalf("breaker %s state = %s, want open", op, b.State())
	}
}

// Webhook ingestion must remain durable while the transfer circuit is open.
func TestWebhookIngestionDuringOpenCircuit(t *testing.T) {
	h := newHarness(t)
	email := "ingest-open@example.com"
	h.registerAndLogin(email)
	h.forceOpen(gateway.OpTransferInitiation)
	h.sendDeposit("ingest_open_ref", 5_000_000, email)
	h.drainJobs()
	if s := h.webhookStatus("ingest_open_ref"); s != "processed" {
		t.Fatalf("webhook status = %s", s)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'ingest_open_ref'`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
}

// A late transfer.success webhook must settle the payout even while the
// provider (and its circuit) is down, because webhooks do not call the provider.
func TestLateSuccessWebhookDuringProviderDowntime(t *testing.T) {
	h := newHarness(t)
	email := "late-downtime@example.com"
	_, userID := setupPayoutCase(t, h, email)
	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerify()
	h.sendDeposit("late_downtime_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "late_downtime_ref")
	h.drainJobs()
	_, reference := h.payoutRow()
	if n := h.count(`SELECT COUNT(*) FROM payment_intents WHERE state = 'unknown'`); n != 1 {
		t.Fatalf("unknown intents = %d", n)
	}

	h.forceOpen(gateway.OpTransferInitiation)
	h.forceOpen(gateway.OpTransferVerification)
	h.sendWebhook(map[string]any{
		"event": "transfer.success",
		"data":  map[string]any{"id": 9, "reference": reference, "status": "success"},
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
	time.Sleep(10 * time.Millisecond)
}
