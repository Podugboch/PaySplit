package tests

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/Podugboch/PaySplit/internal/payment/monnify"
)

// reserveMonnifyAccount inserts an active Monnify collection account for a user.
func (h *harness) reserveMonnifyAccount(userID, accountRef, accountNumber string) {
	h.t.Helper()
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO virtual_accounts
		(user_id, provider, customer_code, provider_account_reference, account_number, account_name, bank_name, status)
		VALUES ($1, 'monnify', $2, $2, $3, 'PAYSPLIT/TEST', 'Moniepoint MFB', 'active')`,
		userID, accountRef, accountNumber); err != nil {
		h.t.Fatalf("reserve monnify account: %v", err)
	}
}

// sendMonnifyWebhook signs and posts a Monnify event.
func (h *harness) sendMonnifyWebhook(t *testing.T, payload map[string]any, sign bool) {
	t.Helper()
	raw := []byte(mustJSON(t, payload))
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/monnify", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if sign {
		req.Header.Set("Monnify-Signature", monnify.SignWebhook(raw, h.cfg.MonnifySecretKey))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("send monnify webhook: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("monnify webhook status %d", resp.StatusCode)
	}
}

func monnifyDepositEvent(reference, accountRef string, amountKobo int64) map[string]any {
	return map[string]any{
		"eventType": "SUCCESSFUL_TRANSACTION",
		"eventData": map[string]any{
			"transactionReference": "MNFY-" + reference,
			"paymentReference":     reference,
			"amountPaid":           naira(amountKobo),
			"paymentStatus":        "PAID",
			"product":              map[string]any{"type": "RESERVED_ACCOUNT", "reference": accountRef},
		},
	}
}

func naira(kobo int64) string {
	return monnify.KoboToNaira(kobo)
}

// A signed Monnify deposit webhook is stored durably, verified and credited
// exactly once, even when delivered twice.
func TestMonnifyDepositWebhookCreditsOnce(t *testing.T) {
	h := newHarness(t)
	email := "monnify-deposit@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.reserveMonnifyAccount(userID, "paysplit-monnify-1", "7777777777")
	h.monnify.seedTransaction("mn_ref_1", "paysplit-monnify-1", 6_000_000, "PAID")

	h.sendMonnifyWebhook(t, monnifyDepositEvent("mn_ref_1", "paysplit-monnify-1", 6_000_000), true)
	h.sendMonnifyWebhook(t, monnifyDepositEvent("mn_ref_1", "paysplit-monnify-1", 6_000_000), true)
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider = 'monnify' AND provider_reference = 'mn_ref_1'`); n != 1 {
		t.Fatalf("monnify deposits = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 6_000_000 {
		t.Fatalf("collection = %d", got)
	}
	h.requireLedgerBalanced()
}

// Unsigned sandbox webhooks are rejected by default.
func TestMonnifyUnsignedWebhookRejected(t *testing.T) {
	h := newHarness(t)
	email := "monnify-unsigned@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.reserveMonnifyAccount(userID, "paysplit-monnify-2", "7777777778")
	raw := []byte(mustJSON(t, monnifyDepositEvent("mn_unsigned", "paysplit-monnify-2", 1_000_000)))
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/monnify", bytes.NewReader(raw))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d", got)
	}
}

// A verified transaction whose reserved account reference is unknown is
// quarantined as a discrepancy, never credited.
func TestMonnifyUnknownReservedAccountQuarantined(t *testing.T) {
	h := newHarness(t)
	email := "monnify-quarantine@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.monnify.seedTransaction("mn_orphan", "not-our-account", 2_000_000, "PAID")

	h.sendMonnifyWebhook(t, monnifyDepositEvent("mn_orphan", "not-our-account", 2_000_000), true)
	h.drainJobs()

	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind = 'unmatched_deposit'`); n != 1 {
		t.Fatalf("discrepancies = %d", n)
	}
}

// A webhook claiming an amount that the verified transaction does not confirm
// is never credited: the reserved account may be real but the amount is not.
func TestMonnifyAmountMismatchNotCredited(t *testing.T) {
	h := newHarness(t)
	email := "monnify-amount@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.reserveMonnifyAccount(userID, "paysplit-monnify-3", "7777777779")
	// Verified provider says 1,000,000 kobo; the event claims 9,000,000.
	h.monnify.seedTransaction("mn_amount", "paysplit-monnify-3", 1_000_000, "PAID")

	h.sendMonnifyWebhook(t, monnifyDepositEvent("mn_amount", "paysplit-monnify-3", 9_000_000), true)
	h.drainJobs()

	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection = %d", got)
	}
}
