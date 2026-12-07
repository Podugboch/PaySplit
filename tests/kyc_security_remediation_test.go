package tests

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/google/uuid"
)

const remediationTestKey = "test-kyc-identity-hmac-key-0123456789abcdef"

// Concurrent duplicate claims: two accounts racing to bind the same BVN —
// exactly one wins the tier; the other is rejected. The DB unique index is
// the backstop if the application pre-check races.
func TestKYCSecurity_ConcurrentDuplicateClaims(t *testing.T) {
	h := newHarness(t)
	tokenA, _ := auditRegister(t, h, "sec-conc-a@example.com", "Adaeze", "Okafor")
	tokenB, _ := auditRegister(t, h, "sec-conc-b@example.com", "Adaeze", "Okafor")
	body := map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}
	statuses := make([]int, 2)
	var wg sync.WaitGroup
	for i, tok := range []string{tokenA, tokenB} {
		wg.Add(1)
		go func(i int, tok string) {
			defer wg.Done()
			st, _, _ := h.do("POST", "/v1/kyc/bvn", body, tok, nil)
			statuses[i] = st
		}(i, tok)
	}
	wg.Wait()
	ones := 0
	for _, st := range statuses {
		if st == http.StatusOK {
			ones++
		}
	}
	if ones != 1 {
		t.Fatalf("concurrent duplicate successes = %d, want exactly 1 (statuses=%v)", ones, statuses)
	}
	tiers := []float64{auditTier(t, h, tokenA), auditTier(t, h, tokenB)}
	sum := tiers[0] + tiers[1]
	if sum != 1 {
		t.Fatalf("tiers = %v, want exactly one tier-1 account", tiers)
	}
	if n := h.count(`SELECT COUNT(*) FROM kyc_verifications WHERE status='verified' AND identifier_fingerprint <> ''`); n != 1 {
		t.Fatalf("verified bound identities = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

// Legitimate same-user re-verification is allowed and idempotent.
func TestKYCSecurity_SameUserReverificationAllowed(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "sec-reverify@example.com", "Adaeze", "Okafor")
	body := map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}
	h.expect("POST", "/v1/kyc/bvn", body, token, http.StatusOK)
	h.expect("POST", "/v1/kyc/bvn", body, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1 after re-verification", tier)
	}
	// Exactly one row carries the bound fingerprint (the re-verification
	// attempt finalizes with it cleared under the unique index).
	if n := h.count(`SELECT COUNT(*) FROM kyc_verifications WHERE status='verified' AND identifier_fingerprint <> ''`); n != 1 {
		t.Fatalf("bound verified rows = %d, want 1", n)
	}
}

func insertPendingVerification(t *testing.T, h *harness, userID, reference string) {
	t.Helper()
	fps := kyc.ParseIdentityKeys("v1", remediationTestKey, "").Fingerprints("bvn", "12345678901")
	if len(fps) == 0 {
		t.Fatal("no fingerprints")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO kyc_verifications
		(user_id, provider, id_type, identifier_masked, status, provider_reference, identifier_fingerprint, metadata)
		VALUES ($1,'bytid','bvn','****8901','pending',$2,$3,'{}'::jsonb)`, userID, reference, fps[0]); err != nil {
		t.Fatalf("insert pending verification: %v", err)
	}
}

func sendVerificationWebhook(t *testing.T, h *harness, eventID, reference string, data map[string]any) int {
	t.Helper()
	payload := []byte(fmt.Sprintf(
		`{"id":%q,"type":"verification.completed","created_at":"2026-12-06T10:00:02.000Z","environment":"test","data":%s}`,
		eventID, mustJSON(t, data)))
	sig := kyc.SignBytidWebhook(payload, h.cfg.BytidWebhookSecret, time.Now())
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/bytid", strings.NewReader(string(payload)))
	req.Header.Set("Bytid-Signature", sig)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

// Stale webhook: a verification completing AFTER the profile was renamed
// must be evaluated against the CURRENT profile and rejected on mismatch.
func TestKYCSecurity_StaleWebhookAfterProfileRenameRejected(t *testing.T) {
	h := newHarness(t)
	token, userID := auditRegister(t, h, "sec-stale@example.com", "Adaeze", "Okafor")
	insertPendingVerification(t, h, userID, "paysplit-stale-1")
	// Profile renamed while the provider check is in flight.
	h.expect("PATCH", "/v1/users/me", map[string]any{"first_name": "Jason"}, token, http.StatusOK)

	code := sendVerificationWebhook(t, h, "evt_stale_1", "paysplit-stale-1", map[string]any{
		"id": "wh-stale-1", "reference": "paysplit-stale-1", "type": "bvn", "service": "bvn",
		"status":        "verified",
		"field_matches": map[string]any{"first_name": true, "last_name": true, "date_of_birth": true},
		"data":          map[string]any{"first_name": "Adaeze", "last_name": "Okafor", "date_of_birth": "1990-01-15"},
	})
	if code != http.StatusOK {
		t.Fatalf("webhook status = %d, want 200 (acknowledged, rejected internally)", code)
	}
	if tier := auditTier(t, h, token); tier != 0 {
		t.Fatalf("tier = %v, want 0 (stale webhook must not upgrade renamed profile)", tier)
	}
	var rowStatus string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT status FROM kyc_verifications WHERE provider_reference='paysplit-stale-1'`).Scan(&rowStatus)
	if rowStatus != "rejected" {
		t.Fatalf("verification row status = %s, want rejected", rowStatus)
	}
}

// Webhook without authoritative names: PaySplit independently fetches the
// verification by reference and applies the same matching.
func TestKYCSecurity_WebhookMissingNamesFetchesByReference(t *testing.T) {
	h := newHarness(t)
	token, userID := auditRegister(t, h, "sec-fetch@example.com", "Adaeze", "Okafor")
	insertPendingVerification(t, h, userID, "paysplit-fetch-1")
	h.bytid.mu.Lock()
	h.bytid.byRef["paysplit-fetch-1"] = map[string]any{
		"id": "wh-fetch-1", "reference": "paysplit-fetch-1", "type": "bvn", "service": "bvn",
		"status": "verified", "id_number": "123*****901",
		"field_matches": map[string]any{"first_name": true, "last_name": true, "date_of_birth": true},
		"face_match":    nil, "duplicate_check": nil,
		"data": map[string]any{"first_name": "Adaeze", "last_name": "Okafor", "date_of_birth": "1990-01-15"},
	}
	h.bytid.mu.Unlock()

	code := sendVerificationWebhook(t, h, "evt_fetch_1", "paysplit-fetch-1", map[string]any{
		"id": "wh-fetch-1", "reference": "paysplit-fetch-1", "type": "bvn", "service": "bvn",
		"status": "verified",
	})
	if code != http.StatusOK {
		t.Fatalf("webhook status = %d, want 200", code)
	}
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1 (fetched authoritative record matched profile)", tier)
	}
}

// Liveness session substitution: user B cannot spend user A's passed
// liveness session on B's face-match submission.
func TestKYCSecurity_LivenessSessionSubstitutionRejected(t *testing.T) {
	h := newHarness(t)
	tokenA, _ := auditRegister(t, h, "sec-live-a@example.com", "Adaeze", "Okafor")
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, tokenA, http.StatusCreated)
	sessA := created["data"].(map[string]any)["liveness_session_id"].(string)
	vidA := created["data"].(map[string]any)["verification"].(map[string]any)["id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+vidA+"/simulate", map[string]any{"outcome": "passed"}, tokenA, http.StatusOK)

	tokenB, _ := auditRegister(t, h, "sec-live-b@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": sessA,
	}, tokenB, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, tokenB); tier != 0 {
		t.Fatalf("user B tier = %v, want 0 (session substitution rejected)", tier)
	}
}

// Historical masked-only records are never treated as bound: a legacy
// verified row (fingerprint ”) + manually granted tier does NOT pass
// Monnify binding; completing real KYC re-binds the identity.
func TestKYCSecurity_HistoricalMaskedOnlyNotBound(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.PaymentProvider = "monnify" })
	token, userID := auditRegister(t, h, "sec-legacy@example.com", "Adaeze", "Okafor")
	// Simulate a pre-remediation verified record (masked only) + tier.
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO kyc_verifications
		(user_id, provider, id_type, identifier_masked, status, metadata)
		VALUES ($1,'bytid','bvn','****8901','verified','{}'::jsonb)`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET kyc_tier=1, kyc_status='verified' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	status, _, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "12345678901",
	}, token, map[string]string{"Idempotency-Key": "sec-legacy-va"})
	if status != http.StatusForbidden {
		t.Fatalf("legacy provisioning status = %d, want 403 identity_mismatch (masked-only never bound)", status)
	}
	// Real re-verification binds the fingerprint; provisioning then works
	// with the same BVN after the liveness ownership upgrade to tier 3.
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	kycOwnershipUpgrade(t, h, token, "12345678901")
	status, resp, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "12345678901",
	}, token, map[string]string{"Idempotency-Key": "sec-legacy-va2"})
	if status != http.StatusCreated {
		t.Fatalf("provisioning after re-verification status = %d resp=%v, want 201", status, resp)
	}
}

// Key rotation: a fingerprint recorded under a PREVIOUS key still blocks a
// duplicate claim by another account after rotation to a new current key.
func TestKYCSecurity_FingerprintRotationDuplicateDetected(t *testing.T) {
	h := newHarness(t)
	tokenA, userA := auditRegister(t, h, "sec-rot-a@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, tokenA, http.StatusOK)
	// Simulate the pre-rotation record: fingerprint under the old key (v0).
	oldFP := kyc.ParseIdentityKeys("v0", "test-kyc-identity-hmac-old-key-0123456789ab", "").Fingerprints("bvn", "12345678901")[0]
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE kyc_verifications SET identifier_fingerprint=$2 WHERE user_id=$1 AND status='verified'`, userA, oldFP); err != nil {
		t.Fatal(err)
	}
	tokenB, _ := auditRegister(t, h, "sec-rot-b@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, tokenB, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, tokenB); tier != 0 {
		t.Fatalf("rotated-key duplicate tier = %v, want 0", tier)
	}
	_ = uuid.Nil
}

// Impersonation via rename: changing the profile to the victim's name and
// passing demographic matching still grants NO financial privileges —
// provisioning requires liveness-backed ownership evidence (tier >= 2),
// and a face-match attempt with the attacker's selfie is rejected by the
// provider (fake suffix-98 = not_matched, mirroring a photo mismatch).
func TestKYCSecurity_RenameThenVerifyGrantsNoFinancialPrivileges(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "sec-impersonate@example.com", "Jason", "Adebayo")
	// Rename profile to the victim's name (allowed pre-verification), then
	// pass demographic matching for the victim's BVN (number ending 98).
	h.expect("PATCH", "/v1/users/me", map[string]any{"first_name": "Adaeze", "last_name": "Okafor"}, token, http.StatusOK)
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678998", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1 (demographic-only)", tier)
	}
	// Provisioning (Paystack default) requires ownership evidence.
	status, _, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{}, token,
		map[string]string{"Idempotency-Key": "sec-imp-va"})
	if status != http.StatusForbidden {
		t.Fatalf("tier-1 provisioning status = %d, want 403 ownership_evidence_required", status)
	}
	// Face-match upgrade with attacker's selfie: provider rejects (photo mismatch).
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678998", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"selfie_image": "ZmFrZQ==",
	}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier after failed face match = %v, want 1", tier)
	}
	status, _, _ = h.do("POST", "/v1/payments/virtual-account", map[string]any{}, token,
		map[string]string{"Idempotency-Key": "sec-imp-va2"})
	if status != http.StatusForbidden {
		t.Fatalf("post-face-match provisioning status = %d, want 403", status)
	}
}

// Tier-1 (demographic-only) cannot create payouts. Phase 10C.3: the
// deposit is now held BEFORE splitting (stronger than the previous
// allocation gate) and funds stay in the collection wallet.
func TestKYCSecurity_DemographicTier1CannotPayout(t *testing.T) {
	h := newHarness(t)
	token, userID := auditRegister(t, h, "sec-tier1@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1", tier)
	}
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})
	h.sendDeposit("sec_tier1_ref", 20_000_000, "sec-tier1@example.com")
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM payouts`); n != 0 {
		t.Fatalf("payouts created at tier 1 = %d, want 0", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions at tier 1 = %d, want 0 (held before splitting)", n)
	}
	if cls := h.classificationOf(t, "sec_tier1_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("classification = %s, want awaiting_confirmation", cls)
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want 20000000 (funds preserved)", got)
	}
	h.requireLedgerBalanced()
}

// Previously issued tokens cannot bypass corrected restrictions: after a
// rename-triggered KYC reset, the old access token gets 403s at gated
// endpoints and the old refresh token is revoked (401).
func TestKYCSecurity_OldTokenCannotBypassAfterRenameReset(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.PaymentProvider = "monnify" })
	token, userID := auditRegister(t, h, "sec-oldtoken@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	kycOwnershipUpgrade(t, h, token, "12345678901")
	// Fresh token pair at tier 3 (the "previously issued" tokens).
	token3, refresh3 := h.login("sec-oldtoken@example.com")
	// Rename away -> atomic KYC reset + refresh revocation.
	h.expect("PATCH", "/v1/users/me", map[string]any{"first_name": "Jason"}, token3, http.StatusOK)
	if tier := auditTier(t, h, token3); tier != 0 {
		t.Fatalf("tier after rename = %v, want 0", tier)
	}
	// Old access token: authentication still parses (stateless) but the
	// ownership gate reads tier from DB and refuses provisioning.
	status, _, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "12345678901",
	}, token3, map[string]string{"Idempotency-Key": "sec-oldtoken-va"})
	if status != http.StatusForbidden {
		t.Fatalf("old-token provisioning status = %d, want 403", status)
	}
	if n := h.monnify.reservedCreateCount(); n != 0 {
		t.Fatalf("provider creates = %d, want 0", n)
	}
	// Old refresh token is revoked server-side (handler maps invalid
	// tokens to 400 invalid_token).
	status, _, _ = h.do("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh3}, "", nil)
	if status != http.StatusBadRequest {
		t.Fatalf("old refresh token status = %d, want 400 invalid_token (revoked)", status)
	}
	_ = userID
}

// Failed liveness challenge: a failed session awards nothing, downgrades
// nothing, and cannot be spent on a face match.
func TestKYCSecurity_FailedLivenessRejected(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "sec-livefail@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token, http.StatusCreated)
	vid := created["data"].(map[string]any)["verification"].(map[string]any)["id"].(string)
	sess := created["data"].(map[string]any)["liveness_session_id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+vid+"/simulate", map[string]any{"outcome": "failed"}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier after failed liveness = %v, want 1 (unchanged)", tier)
	}
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": sess,
	}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier after spending failed session = %v, want 1", tier)
	}
}

// Face mismatch (BVN ending 98 = sandbox photo mismatch): rejected, tier
// stays at the demographic ceiling.
func TestKYCSecurity_FaceMismatchRejected(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "sec-facemismatch@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678998", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1", tier)
	}
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678998", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"selfie_image": "ZmFrZQ==",
	}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier after face mismatch = %v, want 1", tier)
	}
}

// Expired liveness session cannot be spent on a face match.
func TestKYCSecurity_ExpiredSessionRejected(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "sec-expired@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token, http.StatusCreated)
	vid := created["data"].(map[string]any)["verification"].(map[string]any)["id"].(string)
	sess := created["data"].(map[string]any)["liveness_session_id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+vid+"/simulate", map[string]any{"outcome": "expired"}, token, http.StatusOK)
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": sess,
	}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1 (expired session spends nothing)", tier)
	}
}

// Concurrent replay: racing submissions with the same passed session —
// the atomic claim lets exactly one through.
func TestKYCSecurity_ConcurrentSessionReplaySingleUse(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "sec-replay@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token, http.StatusCreated)
	vid := created["data"].(map[string]any)["verification"].(map[string]any)["id"].(string)
	sess := created["data"].(map[string]any)["liveness_session_id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+vid+"/simulate", map[string]any{"outcome": "passed"}, token, http.StatusOK)

	body := map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": sess,
	}
	statuses := make([]int, 4)
	var wg sync.WaitGroup
	for i := range statuses {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, _, _ := h.do("POST", "/v1/kyc/bvn/face-match", body, token, nil)
			statuses[i] = st
		}(i)
	}
	wg.Wait()
	ones := 0
	for _, st := range statuses {
		if st == http.StatusOK {
			ones++
		}
	}
	if ones != 1 {
		t.Fatalf("concurrent session spends succeeded = %d, want exactly 1 (statuses=%v)", ones, statuses)
	}
	if tier := auditTier(t, h, token); tier != 3 {
		t.Fatalf("tier = %v, want 3 (single winning spend)", tier)
	}
}

// NIN success path (previously only mismatch/invalid cases were covered):
// matching profile + demographics awards tier 1 (never tier 2 without
// liveness-backed face match).
func TestKYCSecurity_NINMatchingAwardsTier1(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "sec-nin-ok@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/nin", map[string]any{
		"nin": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1 for plain NIN match", tier)
	}
	// Fingerprint bound under the NIN type (duplicate detection is per-type).
	if n := h.count(`SELECT COUNT(*) FROM kyc_verifications WHERE status='verified' AND id_type='nin' AND identifier_fingerprint <> ''`); n != 1 {
		t.Fatalf("bound NIN rows = %d, want 1", n)
	}
}
