package tests

import (
	"net/http"
	"testing"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/google/uuid"
)

// F2: beneficiary creation through the public API records verified
// provider-specific bank mappings for BOTH providers (registration proof
// for Paystack; live bank-list + name-enquiry proof for Monnify), with
// provenance and timestamps. No direct DB inserts are used.
func TestF2BeneficiaryCreationRecordsVerifiedMappings(t *testing.T) {
	h := newRoutingHarness(t, nil)
	token, _, _ := h.registerAndLogin("f2-create@example.com")
	benID := h.createBeneficiary(token)

	var psStatus, psMethod string
	var psVerified bool
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status, verification_method, verified_at IS NOT NULL
		FROM beneficiary_provider_mappings WHERE beneficiary_id=$1 AND provider='paystack'`, benID).Scan(&psStatus, &psMethod, &psVerified); err != nil {
		t.Fatalf("paystack mapping: %v", err)
	}
	if psStatus != "verified" || psMethod != "recipient_registration" || !psVerified {
		t.Fatalf("paystack mapping = %s/%s verified_at=%v, want verified/recipient_registration/true", psStatus, psMethod, psVerified)
	}
	var mnStatus, mnMethod string
	var mnVerified bool
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status, verification_method, verified_at IS NOT NULL
		FROM beneficiary_provider_mappings WHERE beneficiary_id=$1 AND provider='monnify'`, benID).Scan(&mnStatus, &mnMethod, &mnVerified); err != nil {
		t.Fatalf("monnify mapping: %v", err)
	}
	if mnStatus != "verified" || mnMethod != "monnify_name_enquiry+bank_list" || !mnVerified {
		t.Fatalf("monnify mapping = %s/%s verified_at=%v, want verified via name enquiry", mnStatus, mnMethod, mnVerified)
	}
}

// F2: when the secondary provider cannot verify the destination (name
// enquiry fails — the current real-sandbox behaviour), the mapping is
// recorded UNVERIFIED with provenance and can never authorize routing,
// while beneficiary creation itself still succeeds via Paystack.
func TestF2MonnifyResolutionFailureRecordsUnverifiedMapping(t *testing.T) {
	h := newRoutingHarness(t, nil)
	token, _, _ := h.registerAndLogin("f2-fail@example.com")
	h.monnify.setFailValidate(true)
	benID := h.createBeneficiary(token) // succeeds via Paystack

	var status, method string
	var verifiedSet bool
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status, verification_method, verified_at IS NOT NULL
		FROM beneficiary_provider_mappings WHERE beneficiary_id=$1 AND provider='monnify'`, benID).Scan(&status, &method, &verifiedSet); err != nil {
		t.Fatalf("monnify mapping: %v", err)
	}
	if status != "unverified" || verifiedSet {
		t.Fatalf("monnify mapping = %s verified_at_set=%v, want unverified/nil", status, verifiedSet)
	}
	if method != "monnify_name_enquiry_failed" {
		t.Fatalf("method = %s, want monnify_name_enquiry_failed", method)
	}
}

// F2: changing beneficiary account details invalidates the old mappings
// and re-verifies against the new destination; a subsequently failing
// secondary verification leaves the mapping unverified (never stale-verified).
func TestF2BeneficiaryUpdateInvalidatesAndReverifiesMappings(t *testing.T) {
	h := newRoutingHarness(t, nil)
	token, _, _ := h.registerAndLogin("f2-update@example.com")
	benID := h.createBeneficiary(token)

	// Update account number while Monnify verification now fails.
	h.monnify.setFailValidate(true)
	status, _, _ := h.do("PATCH", "/v1/beneficiaries/"+benID, map[string]any{
		"account_number": "1234567890",
	}, token, nil)
	if status != http.StatusOK {
		t.Fatalf("update status = %d, want 200", status)
	}
	var mnStatus string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status FROM beneficiary_provider_mappings WHERE beneficiary_id=$1 AND provider='monnify'`, benID).Scan(&mnStatus); err != nil {
		t.Fatal(err)
	}
	if mnStatus != "unverified" {
		t.Fatalf("monnify mapping after update = %s, want unverified (stale verified must not survive account change)", mnStatus)
	}
	var psStatus string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status FROM beneficiary_provider_mappings WHERE beneficiary_id=$1 AND provider='paystack'`, benID).Scan(&psStatus); err != nil {
		t.Fatal(err)
	}
	if psStatus != "verified" {
		t.Fatalf("paystack mapping after update = %s, want verified (re-registration proved new pair)", psStatus)
	}

	// Deleting the beneficiary invalidates mappings too.
	status, _, _ = h.do("DELETE", "/v1/beneficiaries/"+benID, nil, token, nil)
	if status != http.StatusOK && status != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 200/204", status)
	}
	if n := h.count(`SELECT COUNT(*) FROM beneficiary_provider_mappings WHERE beneficiary_id=$1 AND status='verified'`, benID); n != 0 {
		t.Fatalf("verified mappings after delete = %d, want 0", n)
	}
}

// F2 + routing integration: a mapping created through normal beneficiary
// creation (no direct inserts) makes Monnify eligible for the proven
// pre-submission reroute path.
func TestF2VerifiedMappingEnablesPreSubmissionReroute(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.BreakerFailureThreshold = 1 })
	tripPaystackCircuit(t, h, "f2-route-trip@example.com")

	email := "f2-route@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token) // records verified mappings via the app
	h.seedRoutingFunding("paystack", 1_000_000_000)
	h.seedRoutingFunding("monnify", 1_000_000_000)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})
	h.sendDeposit("f2_route_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "f2_route_ref")
	var payoutID string
	for i := 0; i < 30; i++ {
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&payoutID); err == nil {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("setup job: %v", err)
		}
	}
	if payoutID == "" {
		t.Fatal("payout not created")
	}
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status = %s, want success via monnify with app-created mapping", s)
	}
	if n := h.monnify.transferCallCount(); n != 1 {
		t.Fatalf("monnify submissions = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}
