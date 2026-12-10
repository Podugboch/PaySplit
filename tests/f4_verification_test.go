package tests

import (
	"net/http"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/google/uuid"
)

// setupF4Payout builds one pending payout for email (funded, mapped via
// app beneficiary creation) without processing it.
func setupF4Payout(t *testing.T, h *harness, email string) (token, userID, payoutID string) {
	t.Helper()
	token, _, userID = h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.seedRoutingFunding("paystack", 1_000_000_000)
	h.seedRoutingFunding("monnify", 1_000_000_000)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})
	h.sendDeposit("f4_"+email+"_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "f4_"+email+"_ref")
	for i := 0; i < 30; i++ {
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&payoutID); err == nil {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("setup job: %v", err)
		}
		if i == 29 {
			t.Fatal("payout not created")
		}
	}
	return token, userID, payoutID
}

func promoteToAdmin(t *testing.T, h *harness, userID string) string {
	t.Helper()
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	// Fresh login so the token carries the admin role claim source-of-truth
	// (role is read from DB per request; login anyway for clarity).
	token, _ := h.login(userIDEmail(t, h, userID))
	return token
}

func userIDEmail(t *testing.T, h *harness, userID string) string {
	t.Helper()
	var email string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT email FROM users WHERE id=$1`, userID).Scan(&email); err != nil {
		t.Fatal(err)
	}
	return email
}

// F4: a bare boolean cannot verify a provider; only scoped passed
// evidence authorizes the pre-submission reroute. Expired evidence,
// authentication-only evidence, wrong-environment evidence and a latest
// failed record all block.
func TestF4EvidenceScopedVerificationGates(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(30 * 24 * time.Hour)
	cases := []struct {
		name  string
		setup func(t *testing.T, h *harness)
	}{
		{"boolean_flag_alone", func(t *testing.T, h *harness) {
			// Harness already sets ROUTING_MONNIFY_VERIFIED=true; revoke
			// evidence with a newer failed record. The flag must not
			// re-authorize.
			h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "failed", nil)
		}},
		{"expired_evidence", func(t *testing.T, h *harness) {
			h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "passed", &past)
		}},
		{"authentication_evidence_only", func(t *testing.T, h *harness) {
			h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "failed", nil)
			h.seedVerificationEvidence("monnify", "production", "authentication", "passed", &future)
		}},
		{"bank_listing_evidence_only", func(t *testing.T, h *harness) {
			h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "failed", nil)
			h.seedVerificationEvidence("monnify", "production", "bank_listing", "passed", &future)
		}},
		{"sandbox_evidence_for_production", func(t *testing.T, h *harness) {
			// Descriptor environment for the fake Monnify (non-sandbox
			// base URL) is production; sandbox-only evidence must not
			// satisfy it. Revoke production scope first.
			h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "failed", nil)
			h.seedVerificationEvidence("monnify", "sandbox", "transfer_initiation", "passed", &future)
		}},
		{"no_evidence_at_all", func(t *testing.T, h *harness) {
			h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "failed", nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRoutingHarness(t, func(c *config.Config) { c.BreakerFailureThreshold = 1 })
			tc.setup(t, h)
			tripPaystackCircuit(t, h, "f4-trip-"+tc.name+"@example.com")
			_, _, payoutID := setupF4Payout(t, h, "f4-"+tc.name+"@example.com")
			pid := uuid.MustParse(payoutID)
			if err := h.app.Payout.ProcessPayout(h.ctx, pid); err == nil {
				t.Fatalf("process: want blocked by %s, got success path", tc.name)
			}
			if n := h.monnify.transferCallCount(); n != 0 {
				t.Fatalf("monnify submissions = %d, want 0 (gate %s)", n, tc.name)
			}
			h.requireLedgerBalanced()
		})
	}
}

// Authorization modeling: while Monnify MFA is enabled on the account,
// Monnify requires manual authorization and must NOT be represented as an
// unattended automatic payout provider — the pre-submission reroute is
// blocked with no submission anywhere.
func TestF4MonnifyMFAEnabledBlocksReroute(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) {
		c.BreakerFailureThreshold = 1
		c.MonnifyMFAEnabled = true
	})
	tripPaystackCircuit(t, h, "f4-mfa-trip@example.com")
	_, _, payoutID := setupF4Payout(t, h, "f4-mfa@example.com")
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err == nil {
		t.Fatal("process: want blocked by authorization_required, got nil")
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify submissions = %d, want 0 (MFA enabled)", n)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack submissions = %d, want 1 (trip payout only)", n)
	}
	h.requireLedgerBalanced()
}

// F4: the admin verify endpoint rejects boolean-only requests and accepts
// scoped evidence; recording passed transfer evidence through the endpoint
// then authorizes the pre-submission reroute.
func TestF4AdminVerifyEndpointRequiresEvidence(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.BreakerFailureThreshold = 1 })
	// Revoke Monnify transfer evidence so routing is blocked initially.
	h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "failed", nil)
	tripPaystackCircuit(t, h, "f4-admin-trip@example.com")
	token, userID, payoutID := setupF4Payout(t, h, "f4-admin@example.com")

	// Non-admin cannot verify.
	status, _, _ := h.do("POST", "/v1/admin/routing/providers/monnify/verify", map[string]any{
		"environment": "production", "capability": "transfer_initiation", "method": "sandbox_test",
		"result": "passed", "evidence_ref": "report-1",
	}, token, nil)
	if status != http.StatusForbidden {
		t.Fatalf("non-admin verify status = %d, want 403", status)
	}
	adminToken := promoteToAdmin(t, h, userID)

	// Boolean-only request is rejected.
	status, _, _ = h.do("POST", "/v1/admin/routing/providers/monnify/verify", map[string]any{
		"verified": true,
	}, adminToken, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("boolean verify status = %d, want 400 evidence_required", status)
	}
	// Still blocked.
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err == nil {
		t.Fatal("process before evidence: want blocked, got nil")
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify submissions = %d, want 0 before evidence", n)
	}
	// Scoped evidence through the endpoint authorizes.
	expires := time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)
	verifyIntent := h.p14ApproveFor(t, adminToken, "routing.verify", "monnify", "f4-verify-1")
	status, resp, _ := h.do("POST", "/v1/admin/routing/providers/monnify/verify", map[string]any{
		"approval_intent_id": verifyIntent,
		"environment":        "production", "capability": "transfer_initiation",
		"method": "sandbox_disbursement_test", "result": "passed",
		"evidence_ref": "sandbox-report-transfer-1", "expires_at": expires,
	}, adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("evidence verify status = %d resp=%v, want 200", status, resp)
	}
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process after evidence: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status = %s, want success via monnify after evidence", s)
	}
	if n := h.monnify.transferCallCount(); n != 1 {
		t.Fatalf("monnify submissions = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}
