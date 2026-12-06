// Package config loads and validates PaySplit configuration from the
// environment. Secrets never have usable production defaults.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// TierLimit is the transaction policy applied to a KYC tier. The values are
// product policy (configurable), not a statement of Nigerian regulatory limits.
type TierLimit struct {
	PayoutPerTransactionKobo int64
	PayoutDailyKobo          int64
	DepositDailyKobo         int64
}

// Config is the fully validated application configuration.
type Config struct {
	Env      string
	AppName  string
	BaseURL  string
	HTTPAddr string

	ShutdownTimeout time.Duration

	DatabaseURL    string
	DBMaxConns     int32
	DBMinConns     int32
	AutoMigrate    bool
	RequestTimeout time.Duration

	JWTSecret     string
	JWTIssuer     string
	JWTAudience   string
	AccessTTL     time.Duration
	RefreshTTL    time.Duration
	RefreshPepper string

	EmailVerificationRequired bool
	PasswordMinLength         int

	PaystackEnabled       bool
	PaystackSecretKey     string
	PaystackBaseURL       string
	PaystackWebhookSecret string
	PaystackPreferredBank string

	KYCProvider string

	BytidEnabled       bool
	BytidAPIKey        string
	BytidBaseURL       string
	BytidWebhookSecret string

	EmailProvider string
	EmailFrom     string
	SMTPHost      string
	SMTPPort      int
	SMTPUsername  string
	SMTPPassword  string
	ResendAPIKey  string

	CORSAllowedOrigins []string

	RateLimitRPS   float64
	RateLimitBurst int

	WorkerConcurrency  int
	WorkerPollInterval time.Duration
	JobMaxAttempts     int
	SchedulerInterval  time.Duration

	// KYC tier policy. Tier 0 may receive deposits but cannot disburse.
	TierLimits [4]TierLimit

	// ReconciliationInterval controls how often pending payouts are queried
	// from the payment provider.
	ReconciliationInterval time.Duration
}

// IsProduction reports whether the app runs in production mode.
func (c *Config) IsProduction() bool { return c.Env == "production" }

// IsDevelopment reports whether the app runs in development mode.
func (c *Config) IsDevelopment() bool { return c.Env == "development" }

// Load reads configuration from the process environment, applies documented
// defaults and validates the result.
func Load() (*Config, error) {
	loadDotEnv()
	c := &Config{
		Env:      getenv("APP_ENV", "development"),
		AppName:  getenv("APP_NAME", "PaySplit"),
		BaseURL:  getenv("BASE_URL", "http://localhost:8080"),
		HTTPAddr: getenv("HTTP_ADDR", ":8080"),

		ShutdownTimeout: getDuration("SHUTDOWN_TIMEOUT", 10*time.Second),

		DatabaseURL:    os.Getenv("DATABASE_URL"),
		DBMaxConns:     int32(getInt("DB_MAX_CONNS", 10)),
		DBMinConns:     int32(getInt("DB_MIN_CONNS", 1)),
		AutoMigrate:    getBool("AUTO_MIGRATE", true),
		RequestTimeout: getDuration("REQUEST_TIMEOUT", 30*time.Second),

		JWTSecret:     os.Getenv("JWT_SECRET"),
		JWTIssuer:     getenv("JWT_ISSUER", "paysplit"),
		JWTAudience:   getenv("JWT_AUDIENCE", "paysplit-api"),
		AccessTTL:     getDuration("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTTL:    getDuration("REFRESH_TOKEN_TTL", 30*24*time.Hour),
		RefreshPepper: os.Getenv("REFRESH_TOKEN_PEPPER"),

		EmailVerificationRequired: getBool("EMAIL_VERIFICATION_REQUIRED", false),
		PasswordMinLength:         getInt("PASSWORD_MIN_LENGTH", 10),

		PaystackSecretKey:     os.Getenv("PAYSTACK_SECRET_KEY"),
		PaystackBaseURL:       getenv("PAYSTACK_BASE_URL", "https://api.paystack.co"),
		PaystackWebhookSecret: os.Getenv("PAYSTACK_WEBHOOK_SECRET"),
		// Optional: when empty, Paystack chooses an available bank for the
		// dedicated account. Never default to a specific bank.
		PaystackPreferredBank: os.Getenv("PAYSTACK_PREFERRED_BANK"),

		KYCProvider:        getenv("KYC_PROVIDER", "bytid"),
		BytidAPIKey:        os.Getenv("BYTID_API_KEY"),
		BytidBaseURL:       getenv("BYTID_BASE_URL", "https://api.bytid.com/v1"),
		BytidWebhookSecret: os.Getenv("BYTID_WEBHOOK_SECRET"),

		EmailProvider: getenv("EMAIL_PROVIDER", "log"),
		EmailFrom:     getenv("EMAIL_FROM", "PaySplit <no-reply@paysplit.local>"),
		SMTPHost:      os.Getenv("SMTP_HOST"),
		SMTPPort:      getInt("SMTP_PORT", 587),
		SMTPUsername:  os.Getenv("SMTP_USERNAME"),
		SMTPPassword:  os.Getenv("SMTP_PASSWORD"),
		ResendAPIKey:  os.Getenv("RESEND_API_KEY"),

		CORSAllowedOrigins: splitCSV(getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:8080")),

		RateLimitRPS:   getFloat("RATE_LIMIT_RPS", 20),
		RateLimitBurst: getInt("RATE_LIMIT_BURST", 40),

		WorkerConcurrency:  getInt("WORKER_CONCURRENCY", 4),
		WorkerPollInterval: getDuration("WORKER_POLL_INTERVAL", time.Second),
		JobMaxAttempts:     getInt("JOB_MAX_ATTEMPTS", 5),
		SchedulerInterval:  getDuration("SCHEDULER_INTERVAL", 30*time.Second),

		ReconciliationInterval: getDuration("RECONCILIATION_INTERVAL", 5*time.Minute),

		TierLimits: [4]TierLimit{
			{
				PayoutPerTransactionKobo: 0,
				PayoutDailyKobo:          0,
				DepositDailyKobo:         getInt64("KYC_TIER0_DEPOSIT_DAILY_KOBO", 0),
			},
			{
				PayoutPerTransactionKobo: getInt64("KYC_TIER1_PAYOUT_PER_TXN_KOBO", 5_000_000),
				PayoutDailyKobo:          getInt64("KYC_TIER1_PAYOUT_DAILY_KOBO", 20_000_000),
				DepositDailyKobo:         getInt64("KYC_TIER1_DEPOSIT_DAILY_KOBO", 50_000_000),
			},
			{
				PayoutPerTransactionKobo: getInt64("KYC_TIER2_PAYOUT_PER_TXN_KOBO", 50_000_000),
				PayoutDailyKobo:          getInt64("KYC_TIER2_PAYOUT_DAILY_KOBO", 200_000_000),
				DepositDailyKobo:         getInt64("KYC_TIER2_DEPOSIT_DAILY_KOBO", 500_000_000),
			},
			{
				PayoutPerTransactionKobo: getInt64("KYC_TIER3_PAYOUT_PER_TXN_KOBO", 500_000_000),
				PayoutDailyKobo:          getInt64("KYC_TIER3_PAYOUT_DAILY_KOBO", 2_000_000_000),
				DepositDailyKobo:         getInt64("KYC_TIER3_DEPOSIT_DAILY_KOBO", 5_000_000_000),
			},
		},
	}

	c.PaystackEnabled = c.PaystackSecretKey != ""
	if c.PaystackWebhookSecret == "" {
		c.PaystackWebhookSecret = c.PaystackSecretKey
	}
	c.BytidEnabled = c.BytidAPIKey != ""

	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) validate() error {
	var problems []string
	if c.DatabaseURL == "" {
		problems = append(problems, "DATABASE_URL is required")
	}
	if len(c.JWTSecret) < 32 {
		problems = append(problems, "JWT_SECRET is required and must be at least 32 characters")
	}
	if len(c.RefreshPepper) < 16 && c.IsProduction() {
		problems = append(problems, "REFRESH_TOKEN_PEPPER must be set (>=16 chars) in production")
	}
	if c.PasswordMinLength < 8 {
		problems = append(problems, "PASSWORD_MIN_LENGTH must be >= 8")
	}
	if c.IsProduction() && c.EmailProvider == "log" {
		problems = append(problems, "EMAIL_PROVIDER=log is not allowed in production")
	}
	if c.EmailProvider == "smtp" && c.SMTPHost == "" {
		problems = append(problems, "SMTP_HOST is required when EMAIL_PROVIDER=smtp")
	}
	if c.EmailProvider == "resend" && c.ResendAPIKey == "" {
		problems = append(problems, "RESEND_API_KEY is required when EMAIL_PROVIDER=resend")
	}
	if c.KYCProvider != "bytid" {
		problems = append(problems, "KYC_PROVIDER must be 'bytid'")
	}
	if c.BytidAPIKey != "" && !strings.HasPrefix(c.BytidAPIKey, "uvk_test_") && !strings.HasPrefix(c.BytidAPIKey, "uvk_live_") {
		problems = append(problems, "BYTID_API_KEY must be a Bytid API key (uvk_test_… for sandbox or uvk_live_… for live)")
	}
	if c.RateLimitRPS <= 0 || c.RateLimitBurst <= 0 {
		problems = append(problems, "RATE_LIMIT_RPS and RATE_LIMIT_BURST must be positive")
	}
	if c.WorkerConcurrency <= 0 {
		problems = append(problems, "WORKER_CONCURRENCY must be positive")
	}
	if len(problems) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(problems, "; "))
	}
	return nil
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// loadDotEnv fills unset variables from a .env file in the working directory.
// Existing non-empty environment variables win, so shells, Compose and
// production deployments always take precedence. Missing files are ignored.
func loadDotEnv() {
	data, err := os.ReadFile(".env")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" || os.Getenv(key) != "" {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		_ = os.Setenv(key, value)
	}
}

func getInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getInt64(key string, fallback int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return n
}

func getFloat(key string, fallback float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return fallback
	}
	return f
}

func getBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
