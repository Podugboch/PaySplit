package middleware

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Regression: ClientIP previously split RemoteAddr on the first ':', so an
// IPv6 loopback peer "[::1]:port" yielded "[" — an invalid inet value that
// made refresh-token INSERTs (and audit inserts) fail with HTTP 500 on
// login when the client connected over IPv6 localhost.
func TestClientIPHandlesIPv4AndIPv6(t *testing.T) {
	cases := []struct{ remote, want string }{
		{"192.0.2.10:44321", "192.0.2.10"},
		{"[::1]:44321", "::1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"[fe80::1%lo0]:8080", "fe80::1"},
		{"192.0.2.10", "192.0.2.10"},
		{"::1", "::1"},
		{"[2001:db8::2]", "2001:db8::2"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/login", nil)
		req.RemoteAddr = tc.remote
		if got := ClientIP(req); got != tc.want {
			t.Fatalf("ClientIP(%q) = %q, want %q", tc.remote, got, tc.want)
		}
		// The result must always be a syntactically valid IP (safe for
		// PostgreSQL inet casts downstream).
		if ip := net.ParseIP(ClientIP(req)); ip == nil {
			t.Fatalf("ClientIP(%q) = %q is not a valid IP", tc.remote, ClientIP(req))
		}
	}
}
