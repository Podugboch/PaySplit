package tests

import (
	"net/http"
	"strings"
	"testing"
)

// Phase 8 security audit tests (OWASP API Security checks against isolated
// test DBs + fake providers; no external calls).

// BOLA: another user's wallet is not readable (404, existence not leaked
// beyond a generic not-found).
func TestPhase8Security_BOLAWallet(t *testing.T) {
	h := newHarness(t)
	tokenA, _, _ := h.registerAndLogin("sec-bola-a@example.com")
	tokenB, _, _ := h.registerAndLogin("sec-bola-b@example.com")
	list := h.expect("GET", "/v1/wallets", nil, tokenA, http.StatusOK)
	wallets := list["data"].([]any)
	if len(wallets) == 0 {
		t.Fatal("user A has no wallets")
	}
	walletID := wallets[0].(map[string]any)["id"].(string)
	status, _, _ := h.do("GET", "/v1/wallets/"+walletID, nil, tokenB, nil)
	if status != http.StatusNotFound {
		t.Fatalf("BOLA wallet GET status = %d, want 404", status)
	}
	status, _, _ = h.do("GET", "/v1/wallets/"+walletID+"/transactions", nil, tokenB, nil)
	if status != http.StatusNotFound {
		t.Fatalf("BOLA wallet transactions status = %d, want 404", status)
	}
}

// Mass assignment: role cannot be self-assigned at registration or profile
// update.
func TestPhase8Security_MassAssignmentRole(t *testing.T) {
	h := newHarness(t)
	// Registration uses strict decoding: a smuggled `role` field is either
	// rejected outright (400) or ignored with role=user — never honoured.
	status, resp, _ := h.do("POST", "/v1/auth/register", map[string]any{
		"email": "sec-mass@example.com", "password": testPassword,
		"first_name": "Mass", "last_name": "Assign", "role": "admin",
	}, "", nil)
	if status == http.StatusCreated {
		if role := resp["data"].(map[string]any)["role"]; role != "user" {
			t.Fatalf("registered role = %v, want user (mass assignment blocked)", role)
		}
	} else if status == http.StatusBadRequest {
		// Rejected account was not created; register normally to continue.
		h.register("sec-mass@example.com")
	} else {
		t.Fatalf("register with role field status = %d, want 201(user) or 400(strict reject): %v", status, resp)
	}
	token, _ := h.login("sec-mass@example.com")
	// Profile update smuggling role must not elevate: 200 (field ignored)
	// or 400 (strict reject) are both acceptable; role must stay `user`.
	patchStatus, _, _ := h.do("PATCH", "/v1/users/me", map[string]any{"role": "admin"}, token, nil)
	if patchStatus != http.StatusOK && patchStatus != http.StatusBadRequest {
		t.Fatalf("PATCH role status = %d, want 200 or 400", patchStatus)
	}
	me := h.expect("GET", "/v1/users/me", nil, token, http.StatusOK)
	if role := me["data"].(map[string]any)["role"]; role != "user" {
		t.Fatalf("role after PATCH = %v, want user", role)
	}
	// And admin endpoints still refuse this account.
	status, _, _ = h.do("GET", "/v1/admin/health", nil, token, nil)
	if status != http.StatusForbidden {
		t.Fatalf("admin health with mass-assigned role status = %d, want 403", status)
	}
}

// SQL injection spot-checks: quotes in credential/identifier inputs are
// treated as data (parameterized queries): login yields 401, malformed
// ids yield 400 — never 500.
func TestPhase8Security_SQLInjectionSpotChecks(t *testing.T) {
	h := newHarness(t)
	status, _, _ := h.do("POST", "/v1/auth/login", map[string]any{
		"email": "' OR '1'='1", "password": "whatever123",
	}, "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("injection login status = %d, want 401", status)
	}
	token, _, _ := h.registerAndLogin("sec-sqli@example.com")
	status, _, _ = h.do("GET", "/v1/beneficiaries/x'%20OR%20'1'='1", nil, token, nil)
	if status != http.StatusBadRequest && status != http.StatusNotFound {
		t.Fatalf("injection beneficiary id status = %d, want 400/404", status)
	}
}

// SSRF: user-controlled redirect URLs are not fetched server-side, and
// plain-http redirect targets are rejected except localhost (the liveness
// redirect allowlist).
func TestPhase8Security_SSRFRedirectRejected(t *testing.T) {
	h := newHarness(t)
	token, _, _ := h.registerAndLogin("sec-ssrf@example.com")
	status, _, _ := h.do("POST", "/v1/kyc/liveness/sessions", map[string]any{
		"redirect_url": "http://169.254.169.254/latest/meta-data/",
	}, token, nil)
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		t.Fatalf("SSRF redirect status = %d, want 400/422", status)
	}
}

// CORS: a disallowed origin is never echoed in Access-Control-Allow-Origin.
func TestPhase8Security_CORSRejectsEvilOrigin(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodOptions, h.server.URL+"/v1/auth/login", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); strings.Contains(got, "evil.example") {
		t.Fatalf("CORS echoed disallowed origin: %q", got)
	}
}

// Excessive data exposure: profile responses never contain password hashes
// or the password itself.
func TestPhase8Security_NoSensitiveDataInProfile(t *testing.T) {
	h := newHarness(t)
	token, _, _ := h.registerAndLogin("sec-expose@example.com")
	me := h.expect("GET", "/v1/users/me", nil, token, http.StatusOK)
	raw := strings.TrimSpace(mustJSON(t, me))
	if strings.Contains(raw, "password_hash") || strings.Contains(raw, testPassword) {
		t.Fatalf("profile response leaked credential material: %s", raw)
	}
}
