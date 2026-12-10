package config

import (
	"strings"
	"testing"
)

// Phase 17: production provider endpoint + signing-secret validation.
func p17ProdEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", "jwt-secret-material-for-production-tests")
	t.Setenv("APP_ENV", "production")
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
	t.Setenv("BASE_URL", "https://example.com")
	t.Setenv("REFRESH_TOKEN_PEPPER", "pepper-material-for-prod-tests")
	t.Setenv("KYC_IDENTITY_HMAC_KEY", "kyc-identity-key-material-for-tests-01")
	t.Setenv("SALARY_SENDER_HMAC_KEY", "salary-sender-key-material-for-tests-02")
	t.Setenv("EMAIL_PROVIDER", "brevo")
	t.Setenv("BREVO_API_KEY", "xkeysib-test")
	t.Setenv("DATA_ENCRYPTION_KEYS", "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	t.Setenv("MFA_REQUIRED_FOR_PRIVILEGED", "true")
	t.Setenv("SANDBOX_ASSESSMENT", "false")
	// Phase 20 final acceptance §A: production requires the independent
	// recovery activation boundary to be configured (paths only; Load
	// validates presence, app wiring loads the key).
	t.Setenv("RECOVERY_ACTIVATION_FILE", "/nonexistent/activation.json")
	t.Setenv("RECOVERY_ACTIVATION_PUBKEY", "/nonexistent/activation-pub.pem")
}

func TestPhase17ProviderEndpointHTTPS(t *testing.T) {
	p17ProdEnv(t)
	t.Setenv("PAYSTACK_BASE_URL", "http://api.paystack.co")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAYSTACK_BASE_URL must be a well-formed https://") {
		t.Fatalf("http paystack URL accepted in prod: err=%v", err)
	}
	t.Setenv("PAYSTACK_BASE_URL", "https://user:pass@api.paystack.co")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAYSTACK_BASE_URL") {
		t.Fatalf("userinfo paystack URL accepted in prod: err=%v", err)
	}
	t.Setenv("PAYSTACK_BASE_URL", "https://api.paystack.co")
	t.Setenv("BYTID_BASE_URL", "http://api.bytid.com/v1")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "BYTID_BASE_URL must be a well-formed https://") {
		t.Fatalf("http bytid URL accepted in prod: err=%v", err)
	}
	t.Setenv("BYTID_BASE_URL", "https://api.bytid.com/v1")
	if _, err := Load(); err != nil {
		t.Fatalf("valid https endpoints rejected: %v", err)
	}
}

func TestPhase17SigningSecretValidation(t *testing.T) {
	p17ProdEnv(t)
	t.Setenv("PAYSTACK_SECRET_KEY", "sk_live_example")
	t.Setenv("PAYSTACK_WEBHOOK_SECRET", "not-a-whsec-secret")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAYSTACK_WEBHOOK_SECRET must be a whsec_") {
		t.Fatalf("non-whsec webhook secret accepted in prod: err=%v", err)
	}
	t.Setenv("PAYSTACK_WEBHOOK_SECRET", "whsec_currentsecretvalue")
	t.Setenv("PAYSTACK_WEBHOOK_SECRET_PREVIOUS", "whsec_currentsecretvalue")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("previous==current whsec accepted: err=%v", err)
	}
	t.Setenv("PAYSTACK_WEBHOOK_SECRET_PREVIOUS", "whsec_previoussecretvalue")
	t.Setenv("MONNIFY_SECRET_KEY_PREVIOUS", "prev-secret")
	t.Setenv("MONNIFY_SECRET_KEY", "prev-secret")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MONNIFY_SECRET_KEY_PREVIOUS must differ") {
		t.Fatalf("monnify previous==current accepted: err=%v", err)
	}
	t.Setenv("MONNIFY_SECRET_KEY", "curr-secret")
	t.Setenv("BYTID_WEBHOOK_SECRET", "bytid-secret-current")
	t.Setenv("BYTID_WEBHOOK_SECRET_PREVIOUS", "bytid-secret-current")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "BYTID_WEBHOOK_SECRET_PREVIOUS must differ") {
		t.Fatalf("bytid previous==current accepted: err=%v", err)
	}
	t.Setenv("BYTID_WEBHOOK_SECRET_PREVIOUS", "bytid-secret-previous")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("valid p17 prod config rejected: %v", err)
	}
	if cfg.PaystackWebhookSecretPrevious == "" || cfg.MonnifySecretKeyPrevious == "" || cfg.BytidWebhookSecretPrevious == "" {
		t.Fatal("previous secret fields not loaded")
	}
}

func TestPhase17CheckpointExplicitModeAndHostAllowlist(t *testing.T) {
	p17ProdEnv(t)
	// Omitted mode in production must fail (no silent policy selection).
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAYSTACK_WEBHOOK_SIGNING_MODE must be explicitly set") {
		t.Fatalf("omitted prod mode err=%v", err)
	}
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
	// Unapproved public host rejected even though it is https.
	t.Setenv("PAYSTACK_BASE_URL", "https://evil.example.com")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "not an approved production provider endpoint") {
		t.Fatalf("unapproved host err=%v", err)
	}
	t.Setenv("PAYSTACK_BASE_URL", "https://api.paystack.co")
	// Modern-only without whsec fails.
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "modern")
	t.Setenv("PAYSTACK_WEBHOOK_SECRET", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAYSTACK_WEBHOOK_SECRET is required when PAYSTACK_WEBHOOK_SIGNING_MODE=modern") {
		t.Fatalf("modern without whsec err=%v", err)
	}
	t.Setenv("PAYSTACK_WEBHOOK_SECRET", "whsec_oksecretvalue")
	if _, err := Load(); err != nil {
		t.Fatalf("valid modern prod config rejected: %v", err)
	}
}
