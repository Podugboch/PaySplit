package tests

import (
	"net/http"
	"testing"

	"github.com/Podugboch/PaySplit/internal/config"
)

// KYC identity-ownership audit tests (2026-12-06).
//
// These tests characterize CURRENT behaviour against the fake Bytid
// (authoritative record: ADAEZE TEST OKAFOR, DOB 1990-01-15; any
// 11-digit number not ending 00/99/98 verifies). Tests named
// *_Vulnerable document confirmed weaknesses: they PASS today by
// asserting the vulnerable outcome, and must be inverted when the
// remediation lands. See docs/KYC_IDENTITY_OWNERSHIP_AUDIT.md.

func auditRegister(t *testing.T, h *harness, email, first, last string) (string, string) {
	t.Helper()
	resp := h.expect("POST", "/v1/auth/register", map[string]any{
		"email": email, "password": testPassword, "first_name": first, "last_name": last,
		"phone": "+2348012345678",
	}, "", http.StatusCreated)
	userID := resp["data"].(map[string]any)["id"].(string)
	token, _ := h.login(email)
	return token, userID
}

func auditTier(t *testing.T, h *harness, token string) float64 {
	t.Helper()
	resp := h.expect("GET", "/v1/kyc/status", nil, token, http.StatusOK)
	return resp["data"].(map[string]any)["kyc_tier"].(float64)
}

// Control: profile name matches the authoritative record and the
// submitted demographics match — verification succeeds legitimately.
func TestKYCAudit_MatchingIdentityControl(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "audit-match@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1 (plain demographic-matched BVN ceilings at tier 1)", tier)
	}
}

// Submitted demographics that mismatch the authoritative record are
// rejected — via the PROVIDER's field_matches, not a PaySplit comparison
// against the registered profile.
func TestKYCAudit_MismatchedSubmittedDemographicsRejected(t *testing.T) {
	cases := []struct {
		name string
		body map[string]any
	}{
		{"first_name", map[string]any{"bvn": "12345678901", "first_name": "Wrong", "last_name": "Okafor", "dob": "1990-01-15"}},
		{"last_name", map[string]any{"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Wrong", "dob": "1990-01-15"}},
		{"dob", map[string]any{"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1980-01-01"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			token, _ := auditRegister(t, h, "audit-mismatch-"+tc.name+"@example.com", "Adaeze", "Okafor")
			h.expect("POST", "/v1/kyc/bvn", tc.body, token, http.StatusUnprocessableEntity)
			if tier := auditTier(t, h, token); tier != 0 {
				t.Fatalf("tier = %v, want 0 after rejection", tier)
			}
		})
	}
}

// SECURE (post-remediation): a user registered as Jason Adebayo can no
// longer verify a BVN belonging to Adaeze Okafor by submitting HER
// demographics — the authoritative record name is compared against the
// registered profile and the attempt is rejected.
func TestKYCAudit_ProfileNameMismatchRejected(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "audit-jason@example.com", "Jason", "Adebayo")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 0 {
		t.Fatalf("tier = %v, want 0 (profile mismatch must not award)", tier)
	}
}

// Provider field_matches on submitted demographics still applies, and
// the authoritative-vs-profile comparison (previous test) is the binding
// control; submitting the attacker's own demographics fails here.
func TestKYCAudit_ProfileDemographicsMismatchRejected(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "audit-jason2@example.com", "Jason", "Adebayo")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Jason", "last_name": "Adebayo", "dob": "1990-01-15",
	}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 0 {
		t.Fatalf("tier = %v, want 0", tier)
	}
}

// SECURE (post-remediation): NIN knowledge alone no longer awards a tier
// when the authoritative record name differs from the registered profile.
func TestKYCAudit_NINProfileMismatchRejected(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "audit-nin@example.com", "Jason", "Adebayo")
	h.expect("POST", "/v1/kyc/nin", map[string]any{"nin": "12345678901"}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 0 {
		t.Fatalf("tier = %v, want 0", tier)
	}
}

// SECURE (post-remediation): the same BVN can be bound to only ONE
// account. The second claim (even with matching profile+demographics) is
// rejected by fingerprint duplicate detection before any provider charge.
func TestKYCAudit_DuplicateBVNSecondClaimRejected(t *testing.T) {
	h := newHarness(t)
	token1, _ := auditRegister(t, h, "audit-dup1@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token1, http.StatusOK)
	if tier := auditTier(t, h, token1); tier != 1 {
		t.Fatalf("first user tier = %v, want 1", tier)
	}
	token2, _ := auditRegister(t, h, "audit-dup2@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token2, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token2); tier != 0 {
		t.Fatalf("second user tier = %v, want 0 (duplicate identity rejected)", tier)
	}
	if n := h.count(`SELECT COUNT(*) FROM kyc_verifications WHERE status='verified' AND id_type='bvn'`); n != 1 {
		t.Fatalf("verified BVN attempts = %d, want 1", n)
	}
}

// SECURE (post-remediation): changing the legal name after KYC resets
// KYC privileges to tier 0 (re-verification required); balances/history
// are preserved (only the tier/status change).
func TestKYCAudit_ProfileChangeAfterKYCResetsTier(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "audit-rename@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1", tier)
	}
	h.expect("PATCH", "/v1/users/me", map[string]any{"first_name": "Renamed", "last_name": "Person"}, token, http.StatusOK)
	me := h.expect("GET", "/v1/users/me", nil, token, http.StatusOK)
	data := me["data"].(map[string]any)
	if data["first_name"] != "Renamed" || data["last_name"] != "Person" {
		t.Fatalf("profile after rename = %v/%v, want Renamed/Person", data["first_name"], data["last_name"])
	}
	if tier := auditTier(t, h, token); tier != 0 {
		t.Fatalf("tier after rename = %v, want 0 (re-verification required)", tier)
	}
}

// (status=verified with no data record and no field_matches) is rejected:
// mandatory authoritative demographic evidence is required.
func TestKYCAudit_MissingAuthoritativeDataRejected(t *testing.T) {
	h := newHarness(t)
	h.bytid.setOmitRecord(true)
	token, _ := auditRegister(t, h, "audit-nodata@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusUnprocessableEntity)
	if tier := auditTier(t, h, token); tier != 0 {
		t.Fatalf("tier = %v, want 0 (no authoritative demographics, no award)", tier)
	}
}

// Selfie-only face match (liveness not_checked) ceilings at tier 1
// post-remediation: tier 2+ requires liveness-backed ownership evidence.
func TestKYCAudit_FaceMatchSelfieOnlyCeilingsTier1(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "audit-face@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn/face-match", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
		"selfie_image": "Zm9v",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1 (selfie-only, liveness not_checked)", tier)
	}
}

// Secure control: a passed liveness session ALONE (no identity document)
// does not award any tier.
func TestKYCAudit_LivenessOnlyDoesNotAwardTier(t *testing.T) {
	h := newHarness(t)
	token, _ := auditRegister(t, h, "audit-live@example.com", "Jason", "Adebayo")
	created := h.expect("POST", "/v1/kyc/liveness/sessions", map[string]any{}, token, http.StatusCreated)
	vid := created["data"].(map[string]any)["verification"].(map[string]any)["id"].(string)
	h.expect("POST", "/v1/kyc/liveness/"+vid+"/simulate", map[string]any{"outcome": "passed"}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 0 {
		t.Fatalf("tier = %v, want 0 (liveness alone awards nothing)", tier)
	}
}

// SECURE (post-remediation): Monnify provisioning identity must match the
// KYC-bound fingerprint AND the user must hold ownership evidence
// (tier >= 2). Tier-1 demographic-only provisioning is refused, a
// different BVN is refused by binding, the bound BVN succeeds.
func TestKYCAudit_MonnifyProvisioningDifferentIdentityRejected(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.PaymentProvider = "monnify" })
	token, _ := auditRegister(t, h, "audit-bind@example.com", "Adaeze", "Okafor")
	h.expect("POST", "/v1/kyc/bvn", map[string]any{
		"bvn": "12345678901", "first_name": "Adaeze", "last_name": "Okafor", "dob": "1990-01-15",
	}, token, http.StatusOK)
	if tier := auditTier(t, h, token); tier != 1 {
		t.Fatalf("tier = %v, want 1", tier)
	}
	// Tier-1 (demographic-only) provisioning with the BOUND BVN still
	// refused: ownership evidence (liveness-backed tier >= 2) required.
	status, _, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "12345678901",
	}, token, map[string]string{"Idempotency-Key": "audit-bind-t1"})
	if status != http.StatusForbidden {
		t.Fatalf("tier-1 bound provisioning status = %d, want 403 ownership_evidence_required", status)
	}
	kycOwnershipUpgrade(t, h, token, "12345678901")
	status, resp, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "33333333333",
	}, token, map[string]string{"Idempotency-Key": "audit-bind-1"})
	if status != http.StatusForbidden {
		t.Fatalf("provision with different BVN status = %d resp=%v, want 403 identity_mismatch", status, resp)
	}
	if n := h.monnify.reservedCreateCount(); n != 0 {
		t.Fatalf("provider reserved creates = %d, want 0 (rejected before provider call)", n)
	}
	status, resp, _ = h.do("POST", "/v1/payments/virtual-account", map[string]any{
		"identity_type": "bvn", "identity_number": "12345678901",
	}, token, map[string]string{"Idempotency-Key": "audit-bind-2"})
	if status != http.StatusCreated {
		t.Fatalf("provision with bound BVN status = %d resp=%v, want 201", status, resp)
	}
	if n := h.monnify.reservedCreateCount(); n != 1 {
		t.Fatalf("provider reserved creates = %d, want 1", n)
	}
}
