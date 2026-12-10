package app

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// Phase 17: provider HTTP clients must not follow redirects
// (credentials must never be forwarded to a redirect destination).
func TestProviderHTTPClientDoesNotFollowRedirects(t *testing.T) {
	targetHit := false
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := providerHTTPClient(2*time.Second, false)
	resp, err := client.Get(srv.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status=%d want 302 surfaced un-followed", resp.StatusCode)
	}
	if targetHit {
		t.Fatal("redirect target was followed")
	}
}

// Phase 17 §I: production dialer refuses non-public destinations
// (loopback/private/link-local incl. IPv4-mapped IPv6) before dialing.
func TestProviderDialerRejectsNonPublicInProduction(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	prod := providerHTTPClient(2*time.Second, true)
	resp, err := prod.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("production client reached loopback TLS server (SSRF guard failed)")
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::ffff:127.0.0.1", "0.0.0.0"} {
		parsed := mustParseIP(t, ip)
		if !isNonPublicIP(parsed) {
			t.Fatalf("isNonPublicIP(%s)=false want true", ip)
		}
	}
	if isNonPublicIP(mustParseIP(t, "8.8.8.8")) {
		t.Fatal("isNonPublicIP(8.8.8.8)=true want false")
	}
}

func mustParseIP(t *testing.T, s string) netip.Addr {
	t.Helper()
	ip, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return ip
}
