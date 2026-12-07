package tests

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/paystack"
)

func (h *harness) sendRawWebhook(t *testing.T, payload map[string]any) {
	t.Helper()
	raw := []byte(mustJSON(t, payload))
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, h.cfg.PaystackWebhookSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("send webhook: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("webhook status %d", resp.StatusCode)
	}
}

// A webhook without authorization data is verified independently and credited
// only when the provider confirms dedicated-account attribution.
func TestMissingAuthorizationUsesProviderVerification(t *testing.T) {
	h := newHarness(t)
	email := "noauth@example.com"
	_, _, userID := h.registerAndLogin(email)
	account := h.ensureCollectionAccount(email)
	h.paystack.seedCollectionTransaction("noauth_ref", 5_000_000, account)

	h.sendRawWebhook(t, map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 101, "reference": "noauth_ref", "amount": 5_000_000, "status": "success",
			"paid_at":  time.Now().UTC().Format(time.RFC3339),
			"customer": map[string]any{"email": email},
		},
	})
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != 5_000_000 {
		t.Fatalf("collection = %d, want 5000000", got)
	}
	h.requireLedgerBalanced()
}

// When verification cannot establish dedicated-account attribution, the
// transaction is quarantined: no credit, no split, persistent discrepancy.
func TestIncompleteVerificationQuarantines(t *testing.T) {
	h := newHarness(t)
	email := "quarantine@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.ensureCollectionAccount(email)
	// The provider knows the transaction but reports no receiver account.
	h.paystack.seedCollectionTransaction("quarantine_ref", 4_000_000, "")

	h.sendRawWebhook(t, map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 102, "reference": "quarantine_ref", "amount": 4_000_000, "status": "success",
			"customer": map[string]any{"email": email},
		},
	})
	h.drainJobs()

	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d, want 0", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'quarantine_ref'`); n != 0 {
		t.Fatal("quarantined transaction was credited")
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind = 'missing_attribution'`); n != 1 {
		t.Fatalf("discrepancies = %d", n)
	}
	h.requireLedgerBalanced()
}

// A forged signature is rejected before storage and changes nothing.
func TestForgedWebhookSignatureRejected(t *testing.T) {
	h := newHarness(t)
	email := "forged@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.ensureCollectionAccount(email)
	raw := []byte(mustJSON(t, map[string]any{
		"event": "charge.success",
		"data": map[string]any{"id": 103, "reference": "forged_ref", "amount": 9_000_000,
			"customer": map[string]any{"email": email}},
	}))
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", bytes.NewReader(raw))
	req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, "wrong-secret"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM webhook_events WHERE event_id LIKE '%forged_ref'`); n != 0 {
		t.Fatal("forged webhook was stored")
	}
}

// A webhook whose receiver account is valid but belongs to another user is
// quarantined, not credited.
func TestMismatchedReceivingAccountQuarantined(t *testing.T) {
	h := newHarness(t)
	emailA := "owner@example.com"
	emailB := "intruder@example.com"
	h.registerAndLogin(emailA)
	_, _, userB := h.registerAndLogin(emailB)
	accountA := h.ensureCollectionAccount(emailA)
	h.ensureCollectionAccount(emailB)

	h.sendWebhook(map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 104, "reference": "mismatch_ref", "amount": 7_000_000, "status": "success",
			"customer":      map[string]any{"email": emailB},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": accountA},
		},
	})
	h.drainJobs()
	if got := h.walletBalance(userB, "collection"); got != 0 {
		t.Fatalf("intruder credited: %d", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind = 'unmatched_deposit'`); n != 1 {
		t.Fatalf("discrepancies = %d", n)
	}
}
