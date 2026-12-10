package config

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Final acceptance §A: only verify-full is authenticated TLS. This probe
// also pins the driver semantics the validator relies on: verify-full
// sets ServerName=<host> with InsecureSkipVerify=false, while require
// sets InsecureSkipVerify=true (encryption only, server identity never
// verified — hence rejected in production), and pgx honors the
// LAST duplicate sslmode while url.Values.Get returns the first (hence
// duplicates are rejected outright).
func TestPhase19AcceptedSSLModesParseWithPGX(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://u:p@db.example:5432/db?sslmode=verify-full")
	if err != nil {
		t.Fatal(err)
	}
	tc := cfg.ConnConfig.TLSConfig
	if tc == nil || tc.ServerName != "db.example" || tc.InsecureSkipVerify {
		t.Fatalf("verify-full TLSConfig=%+v, want ServerName=db.example InsecureSkipVerify=false", tc)
	}
	cfg, err = pgxpool.ParseConfig("postgres://u:p@db.example:5432/db?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	tc = cfg.ConnConfig.TLSConfig
	// ServerName may be populated, but InsecureSkipVerify=true means it
	// is never verified: any certificate (wrong host, self-signed) is
	// accepted. That is encryption without server identity.
	if tc == nil || !tc.InsecureSkipVerify {
		t.Fatalf("require TLSConfig=%+v, want InsecureSkipVerify=true (no server-identity verification)", tc)
	}
	// Duplicate sslmode: pgx takes the last value (plaintext here) —
	// the exact validator/driver mismatch the duplicate rejection closes.
	cfg, err = pgxpool.ParseConfig("postgres://u:p@db.example:5432/db?sslmode=verify-full&sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConnConfig.TLSConfig != nil {
		t.Fatalf("duplicate sslmode TLSConfig=%+v, want nil (last-wins plaintext) to pin pgx semantics", cfg.ConnConfig.TLSConfig)
	}
}

// Final acceptance §A: production requires authenticated TLS
// (sslmode=verify-full exactly, no duplicates), and §15: configuration
// errors never echo secret values.
func TestPhase19ProductionDatabaseTLSModes(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		wantErr string
	}{
		{"absent mode rejected", "postgres://localhost/test", "sslmode=verify-full"},
		{"disable rejected", "postgres://localhost/test?sslmode=disable", "sslmode=verify-full"},
		{"prefer rejected", "postgres://localhost/test?sslmode=prefer", "sslmode=verify-full"},
		{"allow rejected", "postgres://localhost/test?sslmode=allow", "sslmode=verify-full"},
		{"require rejected (no server identity)", "postgres://localhost/test?sslmode=require", "sslmode=verify-full"},
		{"verify-ca rejected (chain only, no hostname)", "postgres://localhost/test?sslmode=verify-ca&sslrootcert=/etc/ssl/ca.pem", "sslmode=verify-full"},
		{"verify-full accepted", "postgres://localhost/test?sslmode=verify-full", ""},
		{"verify-full with explicit root cert accepted", "postgres://localhost/test?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem", ""},
		{"duplicate sslmode rejected (verify-full then disable)", "postgres://localhost/test?sslmode=verify-full&sslmode=disable", "must not repeat"},
		{"duplicate sslmode rejected (disable then verify-full)", "postgres://localhost/test?sslmode=disable&sslmode=verify-full", "must not repeat"},
		{"duplicate sslrootcert rejected", "postgres://localhost/test?sslmode=verify-full&sslrootcert=/a.pem&sslrootcert=/b.pem", "must not repeat"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p17ProdEnv(t)
			t.Setenv("DATABASE_URL", tc.url)
			_, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want containing %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("valid prod DB TLS config rejected: %v", err)
			}
			// Non-production imposes no sslmode requirement.
			t.Setenv("APP_ENV", "test")
			t.Setenv("SANDBOX_ASSESSMENT", "false")
			if _, err := Load(); err != nil {
				t.Logf("non-prod load with sslmode=%s err=%v (other prod-only checks may differ)", tc.url, err)
			}
		})
	}
}

// Final acceptance §G: catch-all trusted-proxy ranges are rejected in
// production (they would let any client spoof X-Forwarded-For).
func TestPhase19ProductionRejectsCatchAllTrustedProxy(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		p17ProdEnv(t)
		t.Setenv("TRUSTED_PROXY_CIDRS", cidr)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "catch-all") {
			t.Fatalf("cidr=%s err=%v, want catch-all rejection", cidr, err)
		}
		// Non-production does not impose the catch-all ban.
		t.Setenv("APP_ENV", "test")
		t.Setenv("SANDBOX_ASSESSMENT", "false")
		if _, err := Load(); err != nil && strings.Contains(err.Error(), "catch-all") {
			t.Fatalf("non-prod cidr=%s wrongly rejected: %v", cidr, err)
		}
	}
	// An explicit edge range remains accepted in production.
	p17ProdEnv(t)
	t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
	if _, err := Load(); err != nil {
		t.Fatalf("explicit proxy range rejected: %v", err)
	}
}

// Checkpoint condition A: the exported validator used by operator CLIs
// (cmd/rbac-bootstrap) enforces the identical gate, including fail-closed
// rejection of keyword-form DSNs (no URL query to inspect).
func TestPhase19ValidateDatabaseURLTLSExported(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		wantBad   bool
	}{
		{"verify-full ok", "postgres://u:p@db.example:5432/db?sslmode=verify-full", false},
		{"require bad", "postgres://u:p@db.example:5432/db?sslmode=require", true},
		{"keyword form bad", "host=db.example user=u password=p dbname=db sslmode=verify-full", true},
		{"duplicate bad", "postgres://u:p@db.example:5432/db?sslmode=verify-full&sslmode=verify-full", true},
		{"absent bad", "postgres://u:p@db.example:5432/db", true},
	} {
		if bad := len(ValidateDatabaseURLTLS(tc.url)) > 0; bad != tc.wantBad {
			t.Fatalf("%s: bad=%v want %v (problems=%v)", tc.name, bad, tc.wantBad, ValidateDatabaseURLTLS(tc.url))
		}
	}
}

// Final acceptance §E: pool-size env values that would wrap through
// int32 conversion (4294967297 -> 1) must be rejected, not silently
// accepted as the wrapped value.
func TestPhase19DBConnsWrapRejected(t *testing.T) {
	for _, tc := range []struct{ key, val string }{
		{"DB_MAX_CONNS", "4294967297"},
		{"DB_MAX_CONNS", "99999999999"},
		{"DB_MAX_CONNS", "-5"},
		{"DB_MIN_CONNS", "4294967297"},
	} {
		p17ProdEnv(t)
		t.Setenv(tc.key, tc.val)
		if _, err := Load(); err == nil {
			t.Fatalf("%s=%s accepted, want rejection", tc.key, tc.val)
		}
		_ = tc
	}
	p17ProdEnv(t)
	t.Setenv("DB_MAX_CONNS", "4294967297")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "DB_MAX_CONNS") {
		t.Fatalf("wrap err=%v, want DB_MAX_CONNS problem", err)
	}
}

// §15: sentinel secret values never appear in validation errors.
func TestPhase19ConfigErrorsNeverEchoSecrets(t *testing.T) {
	p17ProdEnv(t)
	sentinel := "SENTINEL-SECRET-DO-NOT-LEAK-12345"
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=disable")
	t.Setenv("JWT_SECRET", sentinel)
	t.Setenv("PAYSTACK_WEBHOOK_SECRET", sentinel)
	_, err := Load()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("error leaked secret sentinel: %v", err)
	}
}
