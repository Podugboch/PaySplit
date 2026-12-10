package notification

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestTokenV2RecordBinding(t *testing.T) {
	pepper := "test-pepper-material"
	r1, r2 := uuid.NewString(), uuid.NewString()
	ct, err := EncryptTokenForRecord(pepper, r1, "password_reset", "a@example.com", "Reset", "token_ciphertext", "raw-token-value")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "v2.") {
		t.Fatalf("expected v2 envelope, got %q", ct)
	}
	if _, err := DecryptTokenAny(pepper, r1, "password_reset", "a@example.com", "Reset", "token_ciphertext", ct); err != nil {
		t.Fatalf("correct record decrypt: %v", err)
	}
	// Identical-metadata different record must fail.
	if _, err := DecryptTokenAny(pepper, r2, "password_reset", "a@example.com", "Reset", "token_ciphertext", ct); err == nil {
		t.Fatal("cross-record substitution accepted (identical metadata)")
	}
	// Different field / type / recipient must fail.
	for _, tc := range []struct{ typ, recip, subject, field string }{
		{"password_reset", "a@example.com", "Reset", "other_field"},
		{"email_verification", "a@example.com", "Reset", "token_ciphertext"},
		{"password_reset", "b@example.com", "Reset", "token_ciphertext"},
	} {
		if _, err := DecryptTokenAny(pepper, r1, tc.typ, tc.recip, tc.subject, tc.field, ct); err == nil {
			t.Fatalf("substitution accepted: %+v", tc)
		}
	}
	// Tamper.
	bad := ct[:len(ct)-2] + "AA"
	if bad == ct {
		bad = ct[:len(ct)-1] + "A"
	}
	if _, err := DecryptTokenAny(pepper, r1, "password_reset", "a@example.com", "Reset", "token_ciphertext", bad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestTokenV1LegacyFallback(t *testing.T) {
	pepper := "test-pepper-material"
	ct, err := EncryptToken(pepper, TokenAAD("password_reset", "a@example.com", "Reset"), "legacy-token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "v1.") {
		t.Fatalf("expected v1 envelope, got %q", ct)
	}
	pt, err := DecryptTokenAny(pepper, uuid.NewString(), "password_reset", "a@example.com", "Reset", "token_ciphertext", ct)
	if err != nil || pt != "legacy-token" {
		t.Fatalf("legacy fallback: %q err=%v", pt, err)
	}
	if _, err := DecryptTokenAny(pepper, uuid.NewString(), "password_reset", "a@example.com", "Reset", "token_ciphertext", "v9.garbage"); err == nil {
		t.Fatal("unknown version accepted")
	}
}
