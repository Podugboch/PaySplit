package tests

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Regression: login hung/500'd when the client connected over IPv6
// localhost because middleware.ClientIP returned "[" for "[::1]:port",
// which is not a valid PostgreSQL inet for the refresh-token INSERT.
// Login over an IPv6 listener must succeed.
func TestLoginOverIPv6Succeeds(t *testing.T) {
	h := newHarness(t)
	email := "ipv6-login@example.com"
	h.registerAndLogin(email) // registers + logs in over IPv4 (baseline works)

	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	srv6 := httptest.NewUnstartedServer(h.app.Router)
	srv6.Listener = ln
	srv6.Start()
	defer srv6.Close()

	body := mustJSON(t, map[string]any{"email": email, "password": testPassword})
	resp, err := http.Post(srv6.URL+"/v1/auth/login", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("IPv6 login status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		Data struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Data.AccessToken == "" || out.Data.RefreshToken == "" {
		t.Fatalf("IPv6 login returned empty tokens")
	}
	// The refresh token must be usable (stored with a valid inet IP).
	status, okResp, _ := h.do("POST", "/v1/auth/refresh", map[string]any{
		"refresh_token": out.Data.RefreshToken,
	}, "", nil)
	if status != http.StatusOK {
		t.Fatalf("refresh after IPv6 login status = %d resp=%v, want 200", status, okResp)
	}
}
