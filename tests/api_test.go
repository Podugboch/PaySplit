package tests

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/kyc"
)

func TestAuthRegisterLoginRefreshRotation(t *testing.T) {
	h := newHarness(t)
	email := "ada@example.com"
	h.register(email)
	access, refresh := h.login(email)

	resp := h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh}, "", http.StatusOK)
	data := resp["data"].(map[string]any)
	newRefresh := data["refresh_token"].(string)
	if newRefresh == refresh {
		t.Fatal("refresh token was not rotated")
	}

	// Reusing a rotated token is treated as theft and revokes the family.
	h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh}, "", http.StatusBadRequest)
	h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": newRefresh}, "", http.StatusBadRequest)

	// The short-lived access token remains valid until expiry.
	h.expect("GET", "/v1/users/me", nil, access, http.StatusOK)
}

func TestAuthPasswordResetRevokesSessions(t *testing.T) {
	h := newHarness(t)
	email := "reset@example.com"
	h.register(email)
	_, refresh := h.login(email)

	h.expect("POST", "/v1/auth/forgot-password", map[string]any{"email": email}, "", http.StatusAccepted)

	var body string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT body FROM notifications WHERE type = 'password_reset' ORDER BY created_at DESC LIMIT 1`).Scan(&body); err != nil {
		t.Fatalf("read reset email: %v", err)
	}
	m := regexp.MustCompile(`[A-Za-z0-9_-]{40,}`).FindString(body)
	if m == "" {
		t.Fatalf("no token in reset email: %q", body)
	}
	newPassword := "new-correct-horse"
	h.expect("POST", "/v1/auth/reset-password", map[string]any{"token": m, "password": newPassword}, "", http.StatusOK)

	// Old password and old refresh token no longer work.
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh}, "", http.StatusBadRequest)
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": newPassword}, "", http.StatusOK)
}

func TestKYCFlowAndWebhook(t *testing.T) {
	h := newHarness(t)
	email := "kyc@example.com"
	token, _, _ := h.registerAndLogin(email)

	// Remediation: the registered profile name must match the authoritative
	// record ("Adaeze"), not merely the submitted demographics. Correct the
	// profile first (tier-0 renames are unrestricted), then verify.
	h.expect("PATCH", "/v1/users/me", map[string]any{"first_name": "Adaeze"}, token, http.StatusOK)

	// Bytid sandbox record: ADAEZE TEST OKAFOR, dob 1990-01-15. Any
	// 11-digit number not ending 00/99 is verified in the sandbox.
	// A demographic-matched BVN record alone now ceilings at tier 1:
	// tier 2+ requires face-match/liveness ownership evidence.
	resp := h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	data := resp["data"].(map[string]any)
	if tier := data["kyc_tier"].(float64); tier != 1 {
		t.Fatalf("expected tier 1 after plain BVN, got %v", tier)
	}

	// The raw identifier is never returned.
	status := h.expect("GET", "/v1/kyc/status", nil, token, http.StatusOK)
	raw := strings.TrimSpace(mustJSON(t, status))
	if strings.Contains(raw, "12345678901") {
		t.Fatalf("KYC response leaked the raw BVN: %s", raw)
	}

	// Short identifiers are rejected before reaching the provider.
	h.expect("POST", "/v1/kyc/nin", map[string]any{"nin": "123"}, token, http.StatusUnprocessableEntity)
	// Sandbox suffix 00 is not_found at Bytid, which maps to a safe 422.
	h.expect("POST", "/v1/kyc/nin", map[string]any{"nin": "00000000000"}, token, http.StatusUnprocessableEntity)
	// Sandbox suffix 99 is a simulated registry outage: fail-closed 502,
	// never a fabricated success.
	h.expect("POST", "/v1/kyc/nin", map[string]any{"nin": "12345678999"}, token, http.StatusBadGateway)

	// Liveness: create a Bytid session, then reconcile its completion via the
	// signed webhook (not the sandbox simulate hook). A standalone liveness
	// pass below tier 2 does not upgrade by itself.
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token, http.StatusCreated)
	cdata := created["data"].(map[string]any)
	verificationID := cdata["verification"].(map[string]any)["id"].(string)
	bytidSessionID := cdata["liveness_session_id"].(string)
	providerRef := cdata["provider_reference"].(string)
	if bytidSessionID == "" || providerRef == "" || cdata["url"].(string) == "" {
		t.Fatalf("incomplete liveness session response: %v", cdata)
	}

	// A pending session must not upgrade anything yet.
	status = h.expect("GET", "/v1/kyc/status", nil, token, http.StatusOK)
	if tier := status["data"].(map[string]any)["kyc_tier"].(float64); tier != 1 {
		t.Fatalf("pending liveness must not upgrade tier, got %v", tier)
	}

	payload := []byte(fmt.Sprintf(`{"id":"evt_liveness_1","type":"liveness.completed","created_at":"2026-09-27T10:00:02.000Z","environment":"test","data":{"id":%q,"reference":%q,"status":"passed"}}`, bytidSessionID, providerRef))
	sig := kyc.SignBytidWebhook(payload, h.cfg.BytidWebhookSecret, time.Now())
	sendBytidWebhook := func(signature string) int {
		req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/bytid", strings.NewReader(string(payload)))
		req.Header.Set("Bytid-Signature", signature)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	if code := sendBytidWebhook(sig); code != http.StatusOK {
		t.Fatalf("bytid webhook status %d", code)
	}
	status = h.expect("GET", "/v1/kyc/status", nil, token, http.StatusOK)
	if tier := status["data"].(map[string]any)["kyc_tier"].(float64); tier != 1 {
		t.Fatalf("standalone liveness below tier 2 must not upgrade, got %v", tier)
	}

	// BVN face-match driven by a passed liveness session is the ownership
	// path to tier 3 — and consumes the session. (A fresh session is used
	// here because the fake provider tracks session state separately from
	// PaySplit's webhook-verified row.)
	created3 := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token, http.StatusCreated)
	sess3 := created3["data"].(map[string]any)["liveness_session_id"].(string)
	vid3 := created3["data"].(map[string]any)["verification"].(map[string]any)["id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+vid3+"/simulate", map[string]any{"outcome": "passed"}, token, http.StatusOK)
	resp = h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": sess3,
	}, token, http.StatusOK)
	if tier := resp["data"].(map[string]any)["kyc_tier"].(float64); tier != 3 {
		t.Fatalf("expected tier 3 after liveness-backed BVN face match, got %v", tier)
	}
	// Replaying the consumed session is rejected.
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": sess3,
	}, token, http.StatusUnprocessableEntity)

	// Replaying the same event must not create a second record nor re-notify.
	if code := sendBytidWebhook(sig); code != http.StatusOK {
		t.Fatalf("duplicate bytid webhook status %d", code)
	}
	var livenessCount int
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COUNT(*) FROM kyc_verifications WHERE provider_reference = $1`, providerRef).Scan(&livenessCount); err != nil {
		t.Fatal(err)
	}
	if livenessCount != 1 {
		t.Fatalf("duplicate webhook created %d liveness records", livenessCount)
	}

	// Tampered signatures and expired signatures are rejected.
	if code := sendBytidWebhook("t=1,v1=deadbeef"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %d", code)
	}
	expiredSig := kyc.SignBytidWebhook(payload, h.cfg.BytidWebhookSecret, time.Now().Add(-10*time.Minute))
	if code := sendBytidWebhook(expiredSig); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired signature, got %d", code)
	}
	_ = verificationID
}

func TestKYCBytidFaceMatch(t *testing.T) {
	h := newHarness(t)
	token, _, _ := h.registerAndLogin("facematch@example.com")
	// Profile must match the authoritative record (remediation).
	h.expect("PATCH", "/v1/users/me", map[string]any{"first_name": "Adaeze"}, token, http.StatusOK)

	// The explicit face-match route requires a selfie or a liveness session.
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor",
	}, token, http.StatusUnprocessableEntity)

	// A bare selfie proves the face matches but not liveness; post-remediation
	// it ceilings at tier 1 (Bytid reports liveness not_checked).
	resp := h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"selfie_image": "ZmFrZQ==",
	}, token, http.StatusOK)
	if tier := resp["data"].(map[string]any)["kyc_tier"].(float64); tier != 1 {
		t.Fatalf("selfie-only BVN face match: tier %v, want 1", tier)
	}

	// A fresh user doing BVN face match driven by a passed liveness session
	// (sandbox simulate) reaches tier 3 in one verified check.
	token2, _, _ := h.registerAndLogin("facematch2@example.com")
	h.expect("PATCH", "/v1/users/me", map[string]any{"first_name": "Adaeze"}, token2, http.StatusOK)
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token2, http.StatusCreated)
	cdata := created["data"].(map[string]any)
	verificationID := cdata["verification"].(map[string]any)["id"].(string)
	simulated := h.expect("POST", "/v1/kyc/liveness/"+verificationID+"/simulate", map[string]any{"outcome": "passed"}, token2, http.StatusOK)
	if simulated["data"].(map[string]any)["status"] != "passed" {
		t.Fatalf("simulate did not pass: %v", simulated)
	}
	// The liveness-only upgrade does not grant tier 3 by itself; the BVN
	// face-match below uses a *new* passed session, so create one.
	created2 := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token2, http.StatusCreated)
	cdata2 := created2["data"].(map[string]any)
	verificationID2 := cdata2["verification"].(map[string]any)["id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+verificationID2+"/simulate", map[string]any{"outcome": "passed"}, token2, http.StatusOK)
	// Different BVN from the first user's bound identity (duplicate
	// fingerprints across accounts are now rejected by design).
	resp = h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "22222222222", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"liveness_session_id": cdata2["liveness_session_id"].(string),
	}, token2, http.StatusOK)
	if tier := resp["data"].(map[string]any)["kyc_tier"].(float64); tier != 3 {
		t.Fatalf("BVN + passed liveness face match: tier %v, want 3", tier)
	}
}

func TestBeneficiaryLifecycleAndOwnership(t *testing.T) {
	h := newHarness(t)
	token, _, _ := h.registerAndLogin("beneficiary@example.com")

	banks := h.expect("GET", "/v1/banks", nil, token, http.StatusOK)
	if len(banks["data"].([]any)) == 0 {
		t.Fatal("expected bank directory")
	}
	resolved := h.expect("POST", "/v1/beneficiaries/resolve", map[string]any{
		"account_number": "0123456789", "bank_code": "058",
	}, token, http.StatusOK)
	if resolved["data"].(map[string]any)["account_name"] != "JOHN DOE" {
		t.Fatalf("unexpected resolution: %v", resolved)
	}

	id := h.createBeneficiary(token)
	h.expect("GET", "/v1/beneficiaries/"+id, nil, token, http.StatusOK)
	h.expect("PATCH", "/v1/beneficiaries/"+id, map[string]any{"name": "Mum"}, token, http.StatusOK)

	// Another user cannot read or delete it.
	otherToken, _, _ := h.registerAndLogin("other@example.com")
	h.expect("GET", "/v1/beneficiaries/"+id, nil, otherToken, http.StatusNotFound)
	h.expect("DELETE", "/v1/beneficiaries/"+id, nil, otherToken, http.StatusNotFound)

	h.expect("DELETE", "/v1/beneficiaries/"+id, nil, token, http.StatusNoContent)
	list := h.expect("GET", "/v1/beneficiaries", nil, token, http.StatusOK)
	if len(list["data"].([]any)) != 0 {
		t.Fatal("beneficiary was not removed")
	}
	h.expect("POST", "/v1/beneficiaries", map[string]any{
		"name": "Bad", "bank_code": "058", "account_number": "123",
	}, token, http.StatusUnprocessableEntity)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
