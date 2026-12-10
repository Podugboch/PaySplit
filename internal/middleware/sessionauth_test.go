package middleware

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

type fakeParser struct{ p Principal }

func (f fakeParser) ParseAccessToken(string) (Principal, error) {
	if f.p.UserID == uuid.Nil {
		return Principal{}, ErrUnauthenticated
	}
	return f.p, nil
}

type fakeValidator struct {
	fresh Principal
	err   error
}

func (v fakeValidator) ValidateSession(_ context.Context, p Principal) (Principal, error) {
	if v.err != nil {
		return Principal{}, v.err
	}
	v.fresh.UserID = p.UserID
	v.fresh.SessionID = p.SessionID
	v.fresh.TokenVersion = p.TokenVersion
	return v.fresh, nil
}

func sessionReq() *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/users/me", nil)
	r.Header.Set("Authorization", "Bearer x")
	return r
}

func okHandler(captured *Principal) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		*captured = p
		w.WriteHeader(http.StatusOK)
	})
}

func TestAuthenticateWithSessionValidFreshRole(t *testing.T) {
	uid, sid := uuid.New(), uuid.New()
	parser := fakeParser{p: Principal{UserID: uid, Role: "admin", SessionID: sid, TokenVersion: 3}}
	validator := fakeValidator{fresh: Principal{Role: "user"}} // demoted since issuance
	var captured Principal
	h := AuthenticateWithSession(parser, validator)(okHandler(&captured))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, sessionReq())
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if captured.Role != "user" {
		t.Fatalf("stale role propagated: %+v", captured)
	}
}

func TestAuthenticateWithSessionRejectsRevokedAndLegacy(t *testing.T) {
	uid, sid := uuid.New(), uuid.New()
	cases := []struct {
		name      string
		parser    TokenParser
		validator SessionValidator
	}{
		{"revoked", fakeParser{p: Principal{UserID: uid, SessionID: sid, TokenVersion: 1}}, fakeValidator{err: ErrUnauthenticated}},
		{"legacy no session", fakeParser{p: Principal{UserID: uid, Role: "user"}}, fakeValidator{fresh: Principal{Role: "user"}}},
		{"nil validator", fakeParser{p: Principal{UserID: uid, Role: "user", SessionID: sid}}, nil},
	}
	for _, tc := range cases {
		var captured Principal
		h := AuthenticateWithSession(tc.parser, tc.validator)(okHandler(&captured))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, sessionReq())
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status %d, want 401", tc.name, rec.Code)
		}
	}
}

func TestAuthenticateWithSessionFailsClosedOnStoreError(t *testing.T) {
	uid, sid := uuid.New(), uuid.New()
	parser := fakeParser{p: Principal{UserID: uid, SessionID: sid, TokenVersion: 1}}
	validator := fakeValidator{err: fmt.Errorf("%w: connection refused", ErrSessionUnavailable)}
	var captured Principal
	h := AuthenticateWithSession(parser, validator)(okHandler(&captured))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, sessionReq())
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503 (fail closed)", rec.Code)
	}
	if !errors.Is(ErrSessionUnavailable, ErrSessionUnavailable) {
		t.Fatal("sentinel sanity")
	}
}

func TestClientIPTrustedProxies(t *testing.T) {
	proxies, err := ParseTrustedProxies([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(remote, xff string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	// Trusted proxy: leftmost XFF entry wins.
	if got := ClientIPTrusted(mk("10.1.2.3:443", "203.0.113.9, 10.1.2.3"), proxies); got != "203.0.113.9" {
		t.Fatalf("trusted: got %q", got)
	}
	// Untrusted remote: XFF ignored (spoof-proof).
	if got := ClientIPTrusted(mk("198.51.100.7:443", "203.0.113.9"), proxies); got != "198.51.100.7" {
		t.Fatalf("untrusted: got %q", got)
	}
	// No proxies configured: XFF never trusted.
	if got := ClientIPTrusted(mk("10.1.2.3:443", "203.0.113.9"), nil); got != "10.1.2.3" {
		t.Fatalf("no proxies: got %q", got)
	}
	if _, err := ParseTrustedProxies([]string{"not-a-cidr"}); err == nil {
		t.Fatal("invalid CIDR accepted")
	}
	_ = net.ParseIP
}
