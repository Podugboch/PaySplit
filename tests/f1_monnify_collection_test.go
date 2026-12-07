package tests

import (
	"net/http"
	"testing"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/google/uuid"
)

// kycOwnershipUpgrade drives the fake Bytid liveness + BVN face-match flow
// to tier 3 (ownership evidence) for the given BVN number.
func kycOwnershipUpgrade(t *testing.T, h *harness, token, bvn string) {
	t.Helper()
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token, http.StatusCreated)
	cdata := created["data"].(map[string]any)
	vid := cdata["verification"].(map[string]any)["id"].(string)
	sess := cdata["liveness_session_id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+vid+"/simulate", map[string]any{"outcome": "passed"}, token, http.StatusOK)
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": bvn, "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": sess,
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 3 {
		t.Fatalf("tier after liveness-backed face match = %v, want 3", tier)
	}
}

// F1 end-to-end: KYC-approved user -> POST /payments/virtual-account with
// transient BVN -> Monnify reserved account created through the APP ->
// provider_account_reference persisted -> verified Monnify deposit webhook
// -> authoritative attribution -> salary split -> balanced ledger.
// No direct virtual_accounts inserts are used anywhere in this flow.
func TestF1MonnifyCollectionEndToEnd(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.PaymentProvider = "monnify" })
	email := "f1-e2e@example.com"
	identityNumber := "22222222222"
	// Real KYC flow (post-remediation): profile name must match the
	// authoritative BVN record, and provisioning must present the SAME BVN.
	token, userID := auditRegister(t, h, email, "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": identityNumber, "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier after BVN = %v, want 1", tier)
	}
	// Provisioning requires ownership evidence (tier >= 2): upgrade via a
	// liveness-backed face match on the SAME BVN (bound fingerprint).
	kycOwnershipUpgrade(t, h, token, identityNumber)

	// 1) Without identity: explicit actionable error, no provider call.
	status, resp, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{}, token,
		map[string]string{"Idempotency-Key": "f1-va-noidentity"})
	if status != http.StatusBadRequest {
		t.Fatalf("no-identity setup status = %d resp=%v, want 400", status, resp)
	}
	if n := h.monnify.reservedCreateCount(); n != 0 {
		t.Fatalf("reserved creates = %d, want 0 (identity required before any provider call)", n)
	}
	// 2) With transient BVN: account provisioned and reference persisted.
	status, resp, _ = h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": identityNumber,
	}, token, map[string]string{"Idempotency-Key": "f1-va-1"})
	if status != http.StatusCreated {
		t.Fatalf("setup status = %d resp=%v, want 201", status, resp)
	}
	data, _ := resp["data"].(map[string]any)
	if data["provider"] != "monnify" {
		t.Fatalf("provider = %v, want monnify", data["provider"])
	}
	wantRef := "paysplit-" + email
	if data["provider_account_reference"] != wantRef {
		t.Fatalf("provider_account_reference = %v, want %s", data["provider_account_reference"], wantRef)
	}
	var dbProv, dbRef, dbAcct, dbCustomer string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT provider, provider_account_reference, account_number, customer_code
		FROM virtual_accounts WHERE user_id=$1`, userID).Scan(&dbProv, &dbRef, &dbAcct, &dbCustomer); err != nil {
		t.Fatal(err)
	}
	if dbProv != "monnify" || dbRef != wantRef || dbAcct != "8888888888" {
		t.Fatalf("db row = provider=%s ref=%s acct=%s, want monnify/%s/8888888888", dbProv, dbRef, dbAcct, wantRef)
	}
	// The raw identity number must not be persisted anywhere on the account row.
	if dbRef == identityNumber || dbCustomer == identityNumber || dbAcct == identityNumber {
		t.Fatal("raw identity number persisted on virtual account row")
	}
	if it, il := h.monnify.lastIdentity(); it != "bvn" || il != 11 {
		t.Fatalf("fake provider identity record = (%s,%d), want (bvn,11) forwarded transiently", it, il)
	}
	// 3) Duplicate setup returns the existing account without a second
	// provider-side creation.
	status, resp, _ = h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": identityNumber,
	}, token, map[string]string{"Idempotency-Key": "f1-va-2"})
	if status != http.StatusCreated {
		t.Fatalf("second setup status = %d resp=%v", status, resp)
	}
	if n := h.monnify.reservedCreateCount(); n != 1 {
		t.Fatalf("reserved creates = %d, want 1 (no duplicate provisioning)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM virtual_accounts WHERE user_id=$1`, userID); n != 1 {
		t.Fatalf("virtual accounts = %d, want 1", n)
	}

	// 4) Verified Monnify deposit -> attribution -> split (savings rule).
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "amount_kobo": 5_000_000})
	h.monnify.seedTransaction("f1_ref_1", wantRef, 20_000_000, "PAID")
	h.sendMonnifyWebhook(t, monnifyDepositEvent("f1_ref_1", wantRef, 20_000_000), true)
	h.recordAndConfirmDeposit(userID, "f1_ref_1")
	h.drainJobs()

	var depProvider, depUser string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT provider, user_id FROM salary_deposits WHERE provider_reference='f1_ref_1'`).Scan(&depProvider, &depUser); err != nil {
		t.Fatalf("deposit row: %v", err)
	}
	if depProvider != "monnify" || depUser != userID {
		t.Fatalf("deposit attribution = %s/%s, want monnify/%s", depProvider, depUser, userID)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings = %d, want 5000000 (split executed)", got)
	}
	if got := h.walletBalance(userID, "collection"); got != 15_000_000 {
		t.Fatalf("collection = %d, want 15000000", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id IN (SELECT id FROM salary_deposits WHERE provider_reference='f1_ref_1')`); n != 1 {
		t.Fatalf("split executions = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

// F1: a user who has NOT completed KYC cannot create a Monnify collection
// account even when supplying an identity number, and no provider call is
// made.
func TestF1MonnifySetupRequiresKYCAndIdentity(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.PaymentProvider = "monnify" })
	// Tier 0 user (registerAndLogin default: KYC unverified).
	token, _, _ := h.registerAndLogin("f1-tier0@example.com")
	status, _, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "22222222222",
	}, token, map[string]string{"Idempotency-Key": "f1-va-tier0"})
	if status != http.StatusForbidden {
		t.Fatalf("tier0 setup status = %d, want 403 kyc_required", status)
	}
	if n := h.monnify.reservedCreateCount(); n != 0 {
		t.Fatalf("reserved creates = %d, want 0", n)
	}
	// Invalid identity format from a KYC-approved user is rejected locally.
	token2, _ := auditRegister(t, h, "f1-badid@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "22222222222", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token2, http.StatusOK)
	kycOwnershipUpgrade(t, h, token2, "22222222222")
	status, _, _ = h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "passport", "identity_number": "22222222222",
	}, token2, map[string]string{"Idempotency-Key": "f1-va-badid"})
	if status != http.StatusBadRequest {
		t.Fatalf("bad identity type status = %d, want 400", status)
	}
	if n := h.monnify.reservedCreateCount(); n != 0 {
		t.Fatalf("reserved creates = %d, want 0", n)
	}
	_ = uuid.Nil
}

// F1: ambiguous provisioning (response lost after Monnify created the
// account) is recovered by deterministic reference lookup — exactly one
// provider-side account, persisted locally.
func TestF1MonnifyAmbiguousProvisioningRecoversByReference(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.PaymentProvider = "monnify" })
	email := "f1-ambig@example.com"
	token, userID := auditRegister(t, h, email, "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "33333333333", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	kycOwnershipUpgrade(t, h, token, "33333333333")
	h.monnify.dropNextReservedCreate()
	status, resp, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "33333333333",
	}, token, map[string]string{"Idempotency-Key": "f1-va-ambig"})
	if status != http.StatusCreated {
		t.Fatalf("ambiguous setup status = %d resp=%v, want 201 via reference recovery", status, resp)
	}
	if n := h.monnify.reservedCreateCount(); n != 1 {
		t.Fatalf("reserved creates = %d, want 1 (no blind duplicate creation)", n)
	}
	var ref string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT provider_account_reference FROM virtual_accounts WHERE user_id=$1`, userID).Scan(&ref); err != nil {
		t.Fatal(err)
	}
	if ref != "paysplit-"+email {
		t.Fatalf("persisted reference = %s, want paysplit-%s", ref, email)
	}
	h.requireLedgerBalanced()
}

// Deposit discovery: a Monnify deposit whose webhook was missed is found
// by reconciliation listing (per reserved account), verified, attributed
// and split — exactly once across repeated runs.
func TestF1MonnifyDepositReconciliationDiscoversMissedWebhook(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.PaymentProvider = "monnify" })
	email := "f1-recon@example.com"
	token, userID := auditRegister(t, h, email, "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "22222222222", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	kycOwnershipUpgrade(t, h, token, "22222222222")
	status, resp, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "22222222222",
	}, token, map[string]string{"Idempotency-Key": "f1-recon-va"})
	if status != http.StatusCreated {
		t.Fatalf("setup status = %d resp=%v", status, resp)
	}
	wantRef := "paysplit-" + email
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "amount_kobo": 5_000_000})
	// Deposit exists at Monnify but NO webhook is delivered.
	h.monnify.seedTransaction("f1_recon_1", wantRef, 20_000_000, "PAID")
	reconciled, err := h.app.Payout.ReconcileDeposits(h.ctx, 100)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if reconciled < 1 {
		t.Fatalf("reconciled = %d, want >=1 (discovered missed deposit)", reconciled)
	}
	h.confirmAwaitingDeposits(userID)
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider='monnify' AND provider_reference='f1_recon_1' AND user_id=$1`, userID); n != 1 {
		t.Fatalf("monnify deposits = %d, want 1 attributed", n)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings = %d, want 5000000", got)
	}
	// Second reconciliation run must not double-credit.
	if _, err := h.app.Payout.ReconcileDeposits(h.ctx, 100); err != nil {
		t.Fatalf("reconcile 2: %v", err)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider='monnify' AND provider_reference='f1_recon_1'`); n != 1 {
		t.Fatalf("monnify deposits after rerun = %d, want 1", n)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings after rerun = %d, want 5000000 (no double credit)", got)
	}
	h.requireLedgerBalanced()
}
