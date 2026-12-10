package dataprotection

import (
	"encoding/base64"
	"strings"
	"testing"
)

func mustKey(s string) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = s[i%len(s)] + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func testCipher(t *testing.T) *Cipher {
	t.Helper()
	c, err := ParseKeys("k1:"+mustKey("alpha-key-material"), "k1")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFieldCipherRoundTripAndTamper(t *testing.T) {
	c := testCipher(t)
	ct, err := c.Encrypt("kyc_demographics", "rec-1", "verified_first_name", "Adaeze")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "v1.k1.") {
		t.Fatalf("envelope prefix missing: %q", ct)
	}
	pt, err := c.Decrypt("kyc_demographics", "rec-1", "verified_first_name", ct)
	if err != nil || pt != "Adaeze" {
		t.Fatalf("round trip: %q err=%v", pt, err)
	}
	// Tamper one character.
	bad := ct[:len(ct)-2] + "AA"
	if bad == ct {
		bad = ct[:len(ct)-1] + "A"
	}
	if _, err := c.Decrypt("kyc_demographics", "rec-1", "verified_first_name", bad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestFieldCipherSubstitutionResistance(t *testing.T) {
	c := testCipher(t)
	ct, err := c.Encrypt("kyc_demographics", "rec-1", "verified_first_name", "Adaeze")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ purpose, record, field string }{
		{"kyc_demographics", "rec-2", "verified_first_name"}, // different record
		{"kyc_demographics", "rec-1", "verified_last_name"},  // different field
		{"webhook_payload", "rec-1", "verified_first_name"},  // different purpose
	}
	for _, tc := range cases {
		if _, err := c.Decrypt(tc.purpose, tc.record, tc.field, ct); err == nil {
			t.Fatalf("substitution accepted: %+v", tc)
		}
	}
}

func TestFieldCipherWrongAndMissingKeys(t *testing.T) {
	c1 := testCipher(t)
	ct, _ := c1.Encrypt("p", "r", "f", "value")
	other, err := ParseKeys("k1:"+mustKey("completely-different"), "k1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Decrypt("p", "r", "f", ct); err == nil {
		t.Fatal("wrong key material accepted")
	}
	noKey, err := ParseKeys("k9:"+mustKey("other-material"), "k9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noKey.Decrypt("p", "r", "f", ct); err == nil {
		t.Fatal("unknown kid accepted")
	}
	if _, err := c1.Decrypt("p", "r", "f", "v9.k1.whatever"); err == nil {
		t.Fatal("unknown version accepted")
	}
	if _, err := c1.Decrypt("p", "r", "f", "not-an-envelope"); err == nil {
		t.Fatal("malformed envelope accepted")
	}
}

func TestFieldCipherRotation(t *testing.T) {
	spec := "k1:" + mustKey("alpha-key-material") + ",k2:" + mustKey("beta-key-material!")
	old, err := ParseKeys(spec, "k1")
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := old.Encrypt("p", "r", "f", "rotate-me")
	rotated, err := ParseKeys(spec, "k2")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := rotated.Decrypt("p", "r", "f", ct); err != nil || pt != "rotate-me" {
		t.Fatalf("previous-key decrypt: %q err=%v", pt, err)
	}
	re, err := rotated.ReEncrypt("p", "r", "f", ct)
	if err != nil {
		t.Fatal(err)
	}
	if kid, _ := KeyIDOf(re); kid != "k2" {
		t.Fatalf("re-encrypted under kid %q, want k2", kid)
	}
	again, err := rotated.ReEncrypt("p", "r", "f", re)
	if err != nil || again != re {
		t.Fatalf("idempotent re-encrypt: changed=%v err=%v", again != re, err)
	}
}

func TestParseKeysValidation(t *testing.T) {
	bad := []struct{ spec, current string }{
		{"", "k1"},
		{"k1:short", "k1"},
		{"k1:" + mustKey("alpha") + ",k1:" + mustKey("beta"), "k1"},
		{"k1:" + mustKey("alpha"), "k9"},
		{"no-colon-here", "k1"},
	}
	for _, tc := range bad {
		if _, err := ParseKeys(tc.spec, tc.current); err == nil {
			t.Fatalf("accepted bad spec %q current %q", tc.spec, tc.current)
		}
	}
}

func TestRedactJSONAndString(t *testing.T) {
	raw := []byte(`{"event":"charge.success","amount":5000,"customer":{"email":"ada@example.com"},"authorization":{"sender_bank_account_number":"0123456789","channel":"dedicated_nuban"},"reference":"ref-123"}`)
	out := string(RedactJSON(raw))
	for _, leak := range []string{"ada@example.com", "0123456789"} {
		if strings.Contains(out, leak) {
			t.Fatalf("redaction leaked %q in %s", leak, out)
		}
	}
	for _, keep := range []string{"charge.success", "5000", "ref-123", "dedicated_nuban"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("redaction dropped required evidence %q in %s", keep, out)
		}
	}
	s := RedactString("failed for ada@example.com bearer abcdefghij token=supersecretvalue12345678901234567890 account 12345678901")
	for _, leak := range []string{"ada@example.com", "abcdefghij", "supersecretvalue12345678901234567890", "12345678901"} {
		if strings.Contains(s, leak) {
			t.Fatalf("string redaction leaked %q: %s", leak, s)
		}
	}
}
