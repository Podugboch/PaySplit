package tests

import (
	"net/http"
	"regexp"
	"testing"
)

func TestEmailVerificationTokenIsSingleUse(t *testing.T) {
	h := newHarness(t)
	email := "verify@example.com"
	h.register(email)

	var body string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT body FROM notifications WHERE type = 'email_verification' ORDER BY created_at DESC LIMIT 1`).Scan(&body); err != nil {
		t.Fatalf("read verification email: %v", err)
	}
	token := regexp.MustCompile(`[A-Za-z0-9_-]{40,}`).FindString(body)
	if token == "" {
		t.Fatalf("no token in email: %q", body)
	}
	h.expect("POST", "/v1/auth/verify-email", map[string]any{"token": token}, "", http.StatusOK)
	var verified bool
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT email_verified_at IS NOT NULL FROM users WHERE email = $1`, email).Scan(&verified); err != nil {
		t.Fatal(err)
	}
	if !verified {
		t.Fatal("email was not marked verified")
	}
	// Tokens are single use.
	h.expect("POST", "/v1/auth/verify-email", map[string]any{"token": token}, "", http.StatusBadRequest)
}

func TestVirtualAccountProvisioningAndIdempotency(t *testing.T) {
	h := newHarness(t)
	token, _, userID := h.registerAndLogin("virtual@example.com")
	h.setTier(userID, 2) // ownership-verified precondition for provisioning
	headers := map[string]string{"Idempotency-Key": "va-key-1"}

	status, first, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{}, token, headers)
	if status != http.StatusCreated {
		t.Fatalf("status %d: %v", status, first)
	}
	account := first["data"].(map[string]any)
	if account["account_number"] != "9999999999" {
		t.Fatalf("unexpected account: %v", account)
	}

	// Replay returns the stored response without provisioning twice.
	status, second, hdr := h.do("POST", "/v1/payments/virtual-account", map[string]any{}, token, headers)
	if status != http.StatusCreated || hdr.Get("Idempotency-Replayed") != "true" {
		t.Fatalf("replay status %d headers %v", status, hdr)
	}
	if second["data"].(map[string]any)["id"] != account["id"] {
		t.Fatal("replay returned a different account")
	}
	h.expect("GET", "/v1/payments/virtual-account", nil, token, http.StatusOK)

	// A reused key with a different request is rejected.
	status, _, _ = h.do("POST", "/v1/payments/virtual-account", map[string]any{"different": true}, token, headers)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("expected key reuse rejection, got %d", status)
	}
}
