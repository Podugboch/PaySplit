package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDefaultsAndValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("APP_ENV", "development")
	t.Setenv("EMAIL_PROVIDER", "log")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPAddr != ":8080" || cfg.AccessTTL == 0 || cfg.TierLimits[1].PayoutPerTransactionKobo == 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.PaystackEnabled {
		t.Fatal("paystack should be disabled without a secret key")
	}
}

func TestLoadRejectsMissingSecrets(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("JWT_SECRET", "short")
	if _, err := Load(); err == nil {
		t.Fatal("expected validation error")
	}
}

// Phase 10D.1: production requires strong, explicitly generated HMAC key
// material; weak/short keys and malformed rotation entries are rejected.
func TestProductionRequiresStrongHMACKeys(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("APP_ENV", "production")
	t.Setenv("RECOVERY_ACTIVATION_FILE", "/nonexistent/activation.json")
	t.Setenv("RECOVERY_ACTIVATION_PUBKEY", "/nonexistent/activation-pub.pem")
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
	t.Setenv("EMAIL_PROVIDER", "log")
	t.Setenv("SALARY_SENDER_HMAC_KEY", "short")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SALARY_SENDER_HMAC_KEY") {
		t.Fatalf("short salary HMAC key: err=%v, want SALARY_SENDER_HMAC_KEY validation", err)
	}
	t.Setenv("SALARY_SENDER_HMAC_KEY", "salary-sender-key-material-for-tests-02")
	if _, err := Load(); err != nil && strings.Contains(err.Error(), "SALARY_SENDER_HMAC_KEY") {
		t.Fatalf("32-char salary HMAC key rejected: %v", err)
	}
	t.Setenv("SALARY_SENDER_HMAC_PREVIOUS_KEYS", "v0:too-short")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SALARY_SENDER_HMAC_PREVIOUS_KEYS") {
		t.Fatalf("malformed previous key: err=%v, want previous-key validation", err)
	}
}

func TestProductionRejectsLogEmail(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("APP_ENV", "production")
	t.Setenv("RECOVERY_ACTIVATION_FILE", "/nonexistent/activation.json")
	t.Setenv("RECOVERY_ACTIVATION_PUBKEY", "/nonexistent/activation-pub.pem")
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
	t.Setenv("REFRESH_TOKEN_PEPPER", strings.Repeat("p", 16))
	t.Setenv("EMAIL_PROVIDER", "log")
	if _, err := Load(); err == nil {
		t.Fatal("expected production email validation error")
	}
}

func TestProductionBrevoEmailValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", "jwt-secret-material-for-production-tests")
	t.Setenv("APP_ENV", "production")
	t.Setenv("RECOVERY_ACTIVATION_FILE", "/nonexistent/activation.json")
	t.Setenv("RECOVERY_ACTIVATION_PUBKEY", "/nonexistent/activation-pub.pem")
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
	t.Setenv("BASE_URL", "https://example.com")
	t.Setenv("REFRESH_TOKEN_PEPPER", "pepper-material-for-prod-tests")
	t.Setenv("KYC_IDENTITY_HMAC_KEY", "kyc-identity-key-material-for-tests-01")
	t.Setenv("SALARY_SENDER_HMAC_KEY", "salary-sender-key-material-for-tests-02")
	t.Setenv("EMAIL_PROVIDER", "brevo")
	t.Setenv("BREVO_API_KEY", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "BREVO_API_KEY") {
		t.Fatalf("missing Brevo key: err=%v, want BREVO_API_KEY validation", err)
	}
	t.Setenv("BREVO_API_KEY", "xkeysib-test")
	t.Setenv("DATA_ENCRYPTION_KEYS", "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	t.Setenv("MFA_REQUIRED_FOR_PRIVILEGED", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("valid Brevo production config rejected: %v", err)
	}
	if cfg.EmailProvider != "brevo" {
		t.Fatalf("EmailProvider=%q", cfg.EmailProvider)
	}
	// Unknown providers must fail closed at startup, not silently fall
	// back to the log sender in production.
	t.Setenv("EMAIL_PROVIDER", "bogus")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "EMAIL_PROVIDER") {
		t.Fatalf("unknown provider: err=%v, want EMAIL_PROVIDER validation", err)
	}
}

// Sandbox assessment: a publicly hosted (production HTTPS) deployment
// may use sandbox providers ONLY under the explicit SANDBOX_ASSESSMENT
// opt-in. Live credentials/endpoints stay rejected, and the unsigned
// webhook ban and all other production controls are unaffected.
func TestSandboxAssessmentProductionValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", "jwt-secret-material-for-production-tests")
	t.Setenv("APP_ENV", "production")
	t.Setenv("RECOVERY_ACTIVATION_FILE", "/nonexistent/activation.json")
	t.Setenv("RECOVERY_ACTIVATION_PUBKEY", "/nonexistent/activation-pub.pem")
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
	t.Setenv("BASE_URL", "https://example.com")
	t.Setenv("REFRESH_TOKEN_PEPPER", "pepper-material-for-prod-tests")
	t.Setenv("KYC_IDENTITY_HMAC_KEY", "kyc-identity-key-material-for-tests-01")
	t.Setenv("SALARY_SENDER_HMAC_KEY", "salary-sender-key-material-for-tests-02")
	t.Setenv("EMAIL_PROVIDER", "brevo")
	t.Setenv("BREVO_API_KEY", "xkeysib-test")
	t.Setenv("PAYSTACK_SECRET_KEY", "sk_test_example")
	t.Setenv("BYTID_API_KEY", "uvk_test_example")
	t.Setenv("MONNIFY_API_KEY", "test-api-key")
	t.Setenv("MONNIFY_SECRET_KEY", "test-secret-key")
	t.Setenv("MONNIFY_CONTRACT_CODE", "test-contract")
	t.Setenv("MONNIFY_BASE_URL", "https://sandbox.monnify.com")
	t.Setenv("MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS", "false")
	t.Setenv("DATA_ENCRYPTION_KEYS", "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	t.Setenv("MFA_REQUIRED_FOR_PRIVILEGED", "true")

	// Without the explicit opt-in, sandbox Monnify in production fails.
	t.Setenv("SANDBOX_ASSESSMENT", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MONNIFY_BASE_URL must not be the sandbox host in production") {
		t.Fatalf("sandbox without opt-in: err=%v", err)
	}

	// With the opt-in, the same sandbox assessment config loads.
	t.Setenv("SANDBOX_ASSESSMENT", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("sandbox assessment rejected: %v", err)
	}
	if !cfg.SandboxAssessment || !cfg.MonnifyEnabled {
		t.Fatalf("SandboxAssessment=%v MonnifyEnabled=%v", cfg.SandboxAssessment, cfg.MonnifyEnabled)
	}

	// Unsigned sandbox webhooks stay banned even in assessment mode.
	t.Setenv("MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS") {
		t.Fatalf("unsigned webhooks in assessment: err=%v", err)
	}
	t.Setenv("MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS", "false")
	t.Setenv("DATA_ENCRYPTION_KEYS", "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	t.Setenv("MFA_REQUIRED_FOR_PRIVILEGED", "true")

	// Live Monnify endpoint is rejected in assessment mode.
	t.Setenv("MONNIFY_BASE_URL", "https://api.monnify.com")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must be the sandbox host when SANDBOX_ASSESSMENT=true") {
		t.Fatalf("live Monnify endpoint in assessment: err=%v", err)
	}
	t.Setenv("MONNIFY_BASE_URL", "https://sandbox.monnify.com")

	// Live Paystack / Bytid credentials are rejected in assessment mode.
	t.Setenv("PAYSTACK_SECRET_KEY", "sk_live_example")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAYSTACK_SECRET_KEY must be a test key") {
		t.Fatalf("live Paystack key in assessment: err=%v", err)
	}
	t.Setenv("PAYSTACK_SECRET_KEY", "sk_test_example")
	t.Setenv("BYTID_API_KEY", "uvk_live_example")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "BYTID_API_KEY must be a sandbox key") {
		t.Fatalf("live Bytid key in assessment: err=%v", err)
	}
}

// Phase 11 config hardening: APP_ENV enum, placeholder/repeated/equal
// production secrets, HMAC material format for current + previous keys,
// trusted-proxy CIDR validation.
func TestPhase11ConfigHardening(t *testing.T) {
	setup := func() {
		t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
		t.Setenv("JWT_SECRET", strings.Repeat("j-secret-material-", 3))
		t.Setenv("APP_ENV", "production")
		t.Setenv("RECOVERY_ACTIVATION_FILE", "/nonexistent/activation.json")
		t.Setenv("RECOVERY_ACTIVATION_PUBKEY", "/nonexistent/activation-pub.pem")
		t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
		t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
		t.Setenv("BASE_URL", "https://example.com")
		t.Setenv("REFRESH_TOKEN_PEPPER", strings.Repeat("p-secret-material-", 3))
		t.Setenv("KYC_IDENTITY_HMAC_KEY", "kyc-identity-key-material-for-tests-01")
		t.Setenv("SALARY_SENDER_HMAC_KEY", "salary-sender-key-material-for-tests-02")
		t.Setenv("KYC_IDENTITY_HMAC_PREVIOUS_KEYS", "")
		t.Setenv("SALARY_SENDER_HMAC_PREVIOUS_KEYS", "")
		t.Setenv("EMAIL_PROVIDER", "brevo")
		t.Setenv("BREVO_API_KEY", "xkeysib-test")
		t.Setenv("TRUSTED_PROXY_CIDRS", "")
		t.Setenv("DATA_ENCRYPTION_KEYS", "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
		t.Setenv("MFA_REQUIRED_FOR_PRIVILEGED", "true")
	}
	setup()
	if _, err := Load(); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
	// Invalid environment names fail fast (typo must not disable prod checks).
	t.Setenv("APP_ENV", "prodution")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "APP_ENV must be one of") {
		t.Fatalf("invalid APP_ENV: err=%v", err)
	}
	t.Setenv("APP_ENV", "production")
	t.Setenv("RECOVERY_ACTIVATION_FILE", "/nonexistent/activation.json")
	t.Setenv("RECOVERY_ACTIVATION_PUBKEY", "/nonexistent/activation-pub.pem")
	t.Setenv("PAYSTACK_WEBHOOK_SIGNING_MODE", "dual")
	// Placeholder secret from .env.example rejected in production.
	t.Setenv("JWT_SECRET", "change-me-to-at-least-32-random-characters")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "JWT_SECRET") {
		t.Fatalf("placeholder JWT secret: err=%v", err)
	}
	// Repeated-character secret rejected.
	t.Setenv("JWT_SECRET", strings.Repeat("x", 40))
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "JWT_SECRET") {
		t.Fatalf("repeated-char JWT secret: err=%v", err)
	}
	// Cross-purpose secret reuse rejected.
	t.Setenv("JWT_SECRET", strings.Repeat("j-secret-material-", 3))
	t.Setenv("REFRESH_TOKEN_PEPPER", strings.Repeat("j-secret-material-", 3))
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("equal secrets across purposes: err=%v", err)
	}
	t.Setenv("REFRESH_TOKEN_PEPPER", strings.Repeat("p-secret-material-", 3))
	// Short hex HMAC material rejected (32 hex chars = 16 bytes < 32).
	t.Setenv("KYC_IDENTITY_HMAC_KEY", strings.Repeat("ab", 16))
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "KYC_IDENTITY_HMAC_KEY") {
		t.Fatalf("short hex HMAC key: err=%v", err)
	}
	t.Setenv("KYC_IDENTITY_HMAC_KEY", "kyc-identity-key-material-for-tests-01")
	// Malformed previous KYC keys rejected (previously silently dropped).
	t.Setenv("KYC_IDENTITY_HMAC_PREVIOUS_KEYS", "v0:too-short")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "KYC_IDENTITY_HMAC_PREVIOUS_KEYS") {
		t.Fatalf("short previous KYC key: err=%v", err)
	}
	t.Setenv("KYC_IDENTITY_HMAC_PREVIOUS_KEYS", "v0:"+strings.Repeat("z", 40))
	if _, err := Load(); err != nil {
		t.Fatalf("valid previous KYC keys rejected: %v", err)
	}
	// Invalid trusted-proxy CIDR rejected; valid CIDR accepted.
	t.Setenv("TRUSTED_PROXY_CIDRS", "not-a-cidr")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXY_CIDRS") {
		t.Fatalf("invalid proxy CIDR: err=%v", err)
	}
	t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
	if _, err := Load(); err != nil {
		t.Fatalf("valid proxy CIDR rejected: %v", err)
	}
}

func TestPaystackPreferredBankIsOptional(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("EMAIL_PROVIDER", "log")
	t.Setenv("PAYSTACK_PREFERRED_BANK", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PaystackPreferredBank != "" {
		t.Fatalf("expected no default bank, got %q", cfg.PaystackPreferredBank)
	}

	t.Setenv("PAYSTACK_PREFERRED_BANK", "example-bank")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PaystackPreferredBank != "example-bank" {
		t.Fatalf("env override not applied: %q", cfg.PaystackPreferredBank)
	}
}

func TestInvalidTierDefaultsAreZeroSafe(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test?sslmode=verify-full")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("EMAIL_PROVIDER", "log")
	t.Setenv("KYC_TIER1_PAYOUT_PER_TXN_KOBO", "not-a-number")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TierLimits[1].PayoutPerTransactionKobo != 5_000_000 {
		t.Fatalf("expected fallback, got %d", cfg.TierLimits[1].PayoutPerTransactionKobo)
	}
}

func TestLoadReadsDotEnv(t *testing.T) {
	dir := t.TempDir()
	env := strings.Join([]string{
		"DATABASE_URL=postgres://localhost/from-dotenv",
		"JWT_SECRET=" + strings.Repeat("d", 32),
		`EMAIL_FROM="PaySplit <no-reply@paysplit.local>"`,
		"SMTP_HOST=smtp.example.com",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("DATABASE_URL", "")
	t.Setenv("JWT_SECRET", "")
	t.Setenv("EMAIL_FROM", "")
	t.Setenv("SMTP_HOST", "")
	t.Setenv("EMAIL_PROVIDER", "smtp")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DatabaseURL != "postgres://localhost/from-dotenv" || cfg.SMTPHost != "smtp.example.com" {
		t.Fatalf("dotenv values not loaded: %+v", cfg)
	}
	if cfg.EmailFrom != "PaySplit <no-reply@paysplit.local>" {
		t.Fatalf("quoted value not unquoted: %q", cfg.EmailFrom)
	}
}

func TestLoadEnvTakesPrecedenceOverDotEnv(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DATABASE_URL=postgres://localhost/from-dotenv\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("DATABASE_URL", "postgres://localhost/from-shell")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("EMAIL_PROVIDER", "log")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DatabaseURL != "postgres://localhost/from-shell" {
		t.Fatalf("environment should win over .env, got %q", cfg.DatabaseURL)
	}
}
