package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDefaultsAndValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test")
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
	t.Setenv("DATABASE_URL", "postgres://localhost/test")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("APP_ENV", "production")
	t.Setenv("EMAIL_PROVIDER", "log")
	t.Setenv("SALARY_SENDER_HMAC_KEY", "short")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SALARY_SENDER_HMAC_KEY") {
		t.Fatalf("short salary HMAC key: err=%v, want SALARY_SENDER_HMAC_KEY validation", err)
	}
	t.Setenv("SALARY_SENDER_HMAC_KEY", strings.Repeat("k", 32))
	if _, err := Load(); err != nil && strings.Contains(err.Error(), "SALARY_SENDER_HMAC_KEY") {
		t.Fatalf("32-char salary HMAC key rejected: %v", err)
	}
	t.Setenv("SALARY_SENDER_HMAC_PREVIOUS_KEYS", "v0:too-short")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SALARY_SENDER_HMAC_PREVIOUS_KEYS") {
		t.Fatalf("malformed previous key: err=%v, want previous-key validation", err)
	}
}

func TestProductionRejectsLogEmail(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("APP_ENV", "production")
	t.Setenv("REFRESH_TOKEN_PEPPER", strings.Repeat("p", 16))
	t.Setenv("EMAIL_PROVIDER", "log")
	if _, err := Load(); err == nil {
		t.Fatal("expected production email validation error")
	}
}

func TestProductionBrevoEmailValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test")
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	t.Setenv("APP_ENV", "production")
	t.Setenv("BASE_URL", "https://example.com")
	t.Setenv("REFRESH_TOKEN_PEPPER", strings.Repeat("p", 16))
	t.Setenv("KYC_IDENTITY_HMAC_KEY", strings.Repeat("k", 32))
	t.Setenv("SALARY_SENDER_HMAC_KEY", strings.Repeat("k", 32))
	t.Setenv("EMAIL_PROVIDER", "brevo")
	t.Setenv("BREVO_API_KEY", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "BREVO_API_KEY") {
		t.Fatalf("missing Brevo key: err=%v, want BREVO_API_KEY validation", err)
	}
	t.Setenv("BREVO_API_KEY", "xkeysib-test")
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

func TestPaystackPreferredBankIsOptional(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://localhost/test")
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
	t.Setenv("DATABASE_URL", "postgres://localhost/test")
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
