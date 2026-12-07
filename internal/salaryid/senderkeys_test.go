package salaryid

import (
	"strings"
	"testing"
)

func TestSenderKeysVersioning(t *testing.T) {
	k1 := ParseSenderKeys("v1", "key-one-material-0123456789abcdef", "")
	fp1 := k1.FingerprintCurrent("paystack", "058", "0011223344")
	if !strings.HasPrefix(fp1, "v1:") {
		t.Fatalf("fingerprint=%q, want v1: prefix", fp1)
	}
	if !k1.Matches(fp1, "paystack", "058", "0011223344") {
		t.Fatal("current key must match its own fingerprint")
	}
	// Legacy bare-hex form (pre-versioning) also matches under same key.
	bare := FingerprintSenderAccount("key-one-material-0123456789abcdef", "paystack", "058", "0011-223-344")
	if !k1.Matches(bare, "paystack", "058", "0011223344") {
		t.Fatal("legacy bare fingerprint must match")
	}
	// Rotation: v2 current + v1 previous still matches v1 fingerprints.
	k2 := ParseSenderKeys("v2", "key-two-material-0123456789abcdef", "v1:key-one-material-0123456789abcdef")
	if !k2.Matches(fp1, "paystack", "058", "0011223344") {
		t.Fatal("rotated keys must still match v1 fingerprint via previous")
	}
	fp2 := k2.FingerprintCurrent("paystack", "058", "0011223344")
	if !strings.HasPrefix(fp2, "v2:") || fp2 == fp1 {
		t.Fatalf("v2 fingerprint=%q", fp2)
	}
	if k2.Matches(fp2, "paystack", "058", "9999888877") {
		t.Fatal("different account must not match")
	}
	if k2.Matches(fp1, "monnify", "058", "0011223344") {
		t.Fatal("different provider must not match")
	}
	// Empty key: no fingerprint, never matches.
	k0 := ParseSenderKeys("v1", "", "")
	if got := k0.FingerprintCurrent("paystack", "058", "0011223344"); got != "" {
		t.Fatalf("empty key fingerprint=%q, want empty", got)
	}
	if k0.Matches(fp1, "paystack", "058", "0011223344") {
		t.Fatal("empty key must not match anything")
	}
}
