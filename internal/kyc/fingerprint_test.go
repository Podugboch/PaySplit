package kyc

import (
	"strings"
	"testing"
)

// Fingerprints are keyed HMACs: deterministic per key, different across
// key versions, and never containing the raw identifier.
func TestIdentityFingerprintsKeyedAndVersioned(t *testing.T) {
	keys := ParseIdentityKeys("v1", "test-kyc-identity-hmac-key-0123456789abcdef", "v0:test-kyc-identity-hmac-old-key-0123456789ab")
	if !keys.Configured() {
		t.Fatal("keys should be configured")
	}
	fps := keys.Fingerprints("bvn", "12345678901")
	if len(fps) != 2 {
		t.Fatalf("fingerprints = %v, want 2 (current + previous)", fps)
	}
	if !strings.HasPrefix(fps[0], "v1:") {
		t.Fatalf("primary fingerprint = %q, want v1: prefix (current first)", fps[0])
	}
	if fps[0] == fps[1] {
		t.Fatal("fingerprints across key versions must differ")
	}
	if strings.Contains(fps[0], "12345678901") || strings.Contains(fps[1], "12345678901") {
		t.Fatal("fingerprint leaked the raw identifier")
	}
	// Deterministic and normalization-insensitive to separators.
	fps2 := keys.Fingerprints("bvn", "12345 678901")
	if fps2[0] != fps[0] {
		t.Fatalf("normalized fingerprint mismatch: %s vs %s", fps2[0], fps[0])
	}
	// Type separation: same digits under nin differ from bvn.
	nin := keys.Fingerprints("nin", "12345678901")
	if nin[0] == fps[0] {
		t.Fatal("bvn and nin fingerprints must differ")
	}
	// Short/absent key material is treated as unconfigured (fail closed
	// at the service layer).
	if ParseIdentityKeys("v1", "", "").Configured() {
		t.Fatal("empty key must be unconfigured")
	}
	if ParseIdentityKeys("v1", "short", "").Configured() {
		t.Fatal("short key must be unconfigured")
	}
}
