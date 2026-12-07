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

	DatabaseURL string
	DBMaxConns  int32
	DBMinConns  int32
	// DBStatementTimeout bounds a single SQL statement (PostgreSQL
	// statement_timeout). 0 disables the explicit value (pool default 30s).
	DBStatementTimeout time.Duration
	// WorkerJobTimeout bounds one background job handler execution.
	WorkerJobTimeout time.Duration
	// OpsAlertWebhookURL receives operational alert POSTs (optional).
	OpsAlertWebhookURL string
	AutoMigrate        bool
	RequestTimeout     time.Duration

	JWTSecret     string
	JWTIssuer     string
	JWTAudience   string
	AccessTTL     time.Duration
	RefreshTTL    time.Duration
	RefreshPepper string

	EmailVerificationRequired bool
	PasswordMinLength         int

	PaymentProvider       string
	PaystackEnabled       bool
	PaystackSecretKey     string
	PaystackBaseURL       string
	PaystackWebhookSecret string
	PaystackPreferredBank string

	MonnifyEnabled                      bool
	MonnifyAPIKey                       string
	MonnifySecretKey                    string
	MonnifyContractCode                 string
	MonnifyBaseURL                      string
	MonnifySourceAccount                string
	MonnifyAllowUnsignedSandboxWebhooks bool
	// MonnifyMFAEnabled records whether Monnify MFA/OTP authorization is
	// enabled on the merchant account (Monnify default: enabled). While
	// enabled, Monnify is not eligible for unattended automatic payouts.
	// Set false ONLY after Monnify support confirms MFA is disabled.
	MonnifyMFAEnabled bool

	// KYC identity fingerprinting (keyed HMAC of normalized BVN/NIN).
	// Dedicated secret, separate from JWT/refresh secrets. Hex (64 chars)
	// preferred: generate locally with `openssl rand -hex 32`. Required in
	// production (>=32 chars); tier-awarding KYC fails closed without it.
	KYCIdentityHMACKey          string
	KYCIdentityHMACKeyVersion   string
	KYCIdentityHMACPreviousKeys string

	// Salary sender fingerprinting (Phase 10C.2): dedicated HMAC key for
	// trusted-payroll-source matching, separate from the KYC identity key.
	// Generate locally with `openssl rand -hex 32`. Required in production
	// (>=32 chars); without it deposits simply never auto-classify.
	SalarySenderHMACKey          string
	SalarySenderHMACKeyVersion   string
	SalarySenderHMACPreviousKeys string
	// AutoDistributionSuspended (Phase 10C.5): global kill-switch for
	// AUTOMATIC and SCHEDULED distributions across all instances.
	// Deposit crediting and manual owner execution continue while set.
	AutoDistributionSuspended bool

	// SandboxAssessment explicitly opts a publicly hosted deployment
	// (APP_ENV=production over HTTPS) into SANDBOX payment/KYC providers
	// only. When false (default), production rejects sandbox provider
	// endpoints. When true, sandbox endpoints are allowed but live
	// provider credentials/endpoints are rejected, and every other
	// production control (HTTPS BASE_URL, secret strength, HMAC keys,
	// webhook signature checks, unsigned-webhook ban) still applies.
	SandboxAssessment bool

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
	BrevoAPIKey   string

	CORSAllowedOrigins []string

	RateLimitRPS   float64
	RateLimitBurst int

	WorkerConcurrency       int
	WorkerPollInterval      time.Duration
	WorkerLeaseDuration     time.Duration
	WorkerHeartbeatInterval time.Duration
	WorkerDrainTimeout      time.Duration
	JobMaxAttempts          int
	SchedulerInterval       time.Duration

	// DepositReconcileInterval controls how often Paystack transactions are
	// listed to discover salary deposits whose webhook was missed.
	DepositReconcileInterval time.Duration

	// Payment provider resilience.
	ProviderRequestTimeout  time.Duration
	BreakerFailureThreshold int
	BreakerSuccessThreshold int
	BreakerRecoveryPeriod   time.Duration
	BreakerHalfOpenMax      int
	RetryMaxAttempts        int
	RetryInitialDelay       time.Duration
	RetryMaxDelay           time.Duration
	RetryMaxTotal           time.Duration
	RetryBudget             float64
	ProviderHealthInterval  time.Duration
	ProviderHealthTimeout   time.Duration
	ProviderHealthCacheTTL  time.Duration

	// Intelligent payment routing / automatic failover (Phase 6). Automatic
	// failover is disabled by default and configuration alone can never
	// bypass financial safety: a secondary provider additionally needs
	// credentials, explicit enablement, sandbox verification, fresh verified
	// funding, a compatible bank and an eligible circuit/health state.
	RoutingAutoFailoverEnabled     bool
	RoutingPrimaryProvider         string
	RoutingSecondaryProvider       string
	RoutingSecondaryPriority       int
	RoutingRequireVerification     bool
	RoutingMaxFailoverAttempts     int
	RoutingFundingFreshness        time.Duration
	RoutingMinFundingBufferKobo    int64
	RoutingPaystackMinBufferKobo   int64
	RoutingMonnifyMinBufferKobo    int64
	RoutingDecisionTimeout         time.Duration
	RoutingRecoveryStablePeriod    time.Duration
	RoutingPaystackTransferEnabled bool
	RoutingMonnifyTransferEnabled  bool
	RoutingPaystackVerified        bool
	RoutingMonnifyVerified         bool
	RoutingPaystackFeeKobo         int64
	RoutingMonnifyFeeKobo          int64
	RoutingSandboxOnly             bool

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

		DatabaseURL:        os.Getenv("DATABASE_URL"),
		DBMaxConns:         int32(getInt("DB_MAX_CONNS", 10)),
		DBMinConns:         int32(getInt("DB_MIN_CONNS", 1)),
		DBStatementTimeout: getDuration("DB_STATEMENT_TIMEOUT", 30*time.Second),
		WorkerJobTimeout:   getDuration("WORKER_JOB_TIMEOUT", 10*time.Minute),
		OpsAlertWebhookURL: os.Getenv("OPS_ALERT_WEBHOOK_URL"),
		AutoMigrate:        getBool("AUTO_MIGRATE", true),
		RequestTimeout:     getDuration("REQUEST_TIMEOUT", 30*time.Second),

		JWTSecret:     os.Getenv("JWT_SECRET"),
		JWTIssuer:     getenv("JWT_ISSUER", "paysplit"),
		JWTAudience:   getenv("JWT_AUDIENCE", "paysplit-api"),
		AccessTTL:     getDuration("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTTL:    getDuration("REFRESH_TOKEN_TTL", 30*24*time.Hour),
		RefreshPepper: os.Getenv("REFRESH_TOKEN_PEPPER"),

		EmailVerificationRequired: getBool("EMAIL_VERIFICATION_REQUIRED", false),
		PasswordMinLength:         getInt("PASSWORD_MIN_LENGTH", 10),

		PaymentProvider:       getenv("PAYMENT_PROVIDER", "paystack"),
		PaystackSecretKey:     os.Getenv("PAYSTACK_SECRET_KEY"),
		PaystackBaseURL:       getenv("PAYSTACK_BASE_URL", "https://api.paystack.co"),
		PaystackWebhookSecret: os.Getenv("PAYSTACK_WEBHOOK_SECRET"),
		// Optional: when empty, Paystack chooses an available bank for the
		// dedicated account. Never default to a specific bank.
		PaystackPreferredBank: os.Getenv("PAYSTACK_PREFERRED_BANK"),

		MonnifyAPIKey:                       os.Getenv("MONNIFY_API_KEY"),
		MonnifySecretKey:                    os.Getenv("MONNIFY_SECRET_KEY"),
		MonnifyContractCode:                 os.Getenv("MONNIFY_CONTRACT_CODE"),
		MonnifyBaseURL:                      getenv("MONNIFY_BASE_URL", "https://sandbox.monnify.com"),
		MonnifySourceAccount:                os.Getenv("MONNIFY_SOURCE_ACCOUNT_NUMBER"),
		MonnifyAllowUnsignedSandboxWebhooks: getBool("MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS", false),
		MonnifyMFAEnabled:                   getBool("MONNIFY_MFA_ENABLED", true),

		SalarySenderHMACKey:          os.Getenv("SALARY_SENDER_HMAC_KEY"),
		SalarySenderHMACKeyVersion:   getenv("SALARY_SENDER_HMAC_KEY_VERSION", "v1"),
		SalarySenderHMACPreviousKeys: os.Getenv("SALARY_SENDER_HMAC_PREVIOUS_KEYS"),
		AutoDistributionSuspended:    getBool("AUTO_DISTRIBUTION_SUSPENDED", false),
		SandboxAssessment:            getBool("SANDBOX_ASSESSMENT", false),
		KYCIdentityHMACKey:           os.Getenv("KYC_IDENTITY_HMAC_KEY"),
		KYCIdentityHMACKeyVersion:    getenv("KYC_IDENTITY_HMAC_KEY_VERSION", "v1"),
		KYCIdentityHMACPreviousKeys:  os.Getenv("KYC_IDENTITY_HMAC_PREVIOUS_KEYS"),

		KYCProvider:        getenv("KYC_PROVIDER", "bytid"),
		BytidAPIKey:        os.Getenv("BYTID_API_KEY"),
		BytidBaseURL:       getenv("BYTID_BASE_URL", "https://api.bytid.com/v1"),
		BytidWebhookSecret: os.Getenv("BYTID_WEBHOOK_SECRET"),

		EmailProvider: strings.ToLower(strings.TrimSpace(getenv("EMAIL_PROVIDER", "log"))),
		EmailFrom:     getenv("EMAIL_FROM", "PaySplit <no-reply@paysplit.local>"),
		SMTPHost:      os.Getenv("SMTP_HOST"),
		SMTPPort:      getInt("SMTP_PORT", 587),
		SMTPUsername:  os.Getenv("SMTP_USERNAME"),
		SMTPPassword:  os.Getenv("SMTP_PASSWORD"),
		ResendAPIKey:  os.Getenv("RESEND_API_KEY"),
		BrevoAPIKey:   os.Getenv("BREVO_API_KEY"),

		CORSAllowedOrigins: splitCSV(getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:8080")),

		RateLimitRPS:   getFloat("RATE_LIMIT_RPS", 20),
		RateLimitBurst: getInt("RATE_LIMIT_BURST", 40),

		WorkerConcurrency:        getInt("WORKER_CONCURRENCY", 4),
		WorkerPollInterval:       getDuration("WORKER_POLL_INTERVAL", time.Second),
		WorkerLeaseDuration:      getDuration("WORKER_LEASE_DURATION", time.Minute),
		WorkerHeartbeatInterval:  getDuration("WORKER_HEARTBEAT_INTERVAL", 20*time.Second),
		WorkerDrainTimeout:       getDuration("WORKER_DRAIN_TIMEOUT", 30*time.Second),
		JobMaxAttempts:           getInt("JOB_MAX_ATTEMPTS", 5),
		SchedulerInterval:        getDuration("SCHEDULER_INTERVAL", 30*time.Second),
		DepositReconcileInterval: getDuration("DEPOSIT_RECONCILE_INTERVAL", 10*time.Minute),

		ProviderRequestTimeout:  getDuration("PROVIDER_REQUEST_TIMEOUT", 20*time.Second),
		BreakerFailureThreshold: getInt("BREAKER_FAILURE_THRESHOLD", 5),
		BreakerSuccessThreshold: getInt("BREAKER_SUCCESS_THRESHOLD", 2),
		BreakerRecoveryPeriod:   getDuration("BREAKER_RECOVERY_PERIOD", 30*time.Second),
		BreakerHalfOpenMax:      getInt("BREAKER_HALF_OPEN_MAX", 1),
		RetryMaxAttempts:        getInt("PROVIDER_RETRY_MAX_ATTEMPTS", 3),
		RetryInitialDelay:       getDuration("PROVIDER_RETRY_INITIAL_DELAY", 500*time.Millisecond),
		RetryMaxDelay:           getDuration("PROVIDER_RETRY_MAX_DELAY", 10*time.Second),
		RetryMaxTotal:           getDuration("PROVIDER_RETRY_MAX_TOTAL", 30*time.Second),
		RetryBudget:             getFloat("PROVIDER_RETRY_BUDGET", 10),
		ProviderHealthInterval:  getDuration("PROVIDER_HEALTH_INTERVAL", 2*time.Minute),
		ProviderHealthTimeout:   getDuration("PROVIDER_HEALTH_TIMEOUT", 10*time.Second),
		ProviderHealthCacheTTL:  getDuration("PROVIDER_HEALTH_CACHE_TTL", 60*time.Second),

		RoutingAutoFailoverEnabled:     getBool("ROUTING_AUTO_FAILOVER_ENABLED", false),
		RoutingPrimaryProvider:         strings.ToLower(getenv("ROUTING_PRIMARY_PROVIDER", "paystack")),
		RoutingSecondaryProvider:       strings.ToLower(getenv("ROUTING_SECONDARY_PROVIDER", "monnify")),
		RoutingSecondaryPriority:       getInt("ROUTING_SECONDARY_PRIORITY", 100),
		RoutingRequireVerification:     getBool("ROUTING_REQUIRE_PROVIDER_VERIFICATION", true),
		RoutingMaxFailoverAttempts:     getInt("ROUTING_MAX_FAILOVER_ATTEMPTS", 1),
		RoutingFundingFreshness:        getDuration("ROUTING_FUNDING_FRESHNESS", 10*time.Minute),
		RoutingMinFundingBufferKobo:    getInt64("ROUTING_MIN_FUNDING_BUFFER_KOBO", 0),
		RoutingPaystackMinBufferKobo:   getInt64("PAYSTACK_MIN_FUNDING_BUFFER_KOBO", 0),
		RoutingMonnifyMinBufferKobo:    getInt64("MONNIFY_MIN_FUNDING_BUFFER_KOBO", 0),
		RoutingDecisionTimeout:         getDuration("ROUTING_DECISION_TIMEOUT", 5*time.Second),
		RoutingRecoveryStablePeriod:    getDuration("ROUTING_RECOVERY_STABLE_PERIOD", 2*time.Minute),
		RoutingPaystackTransferEnabled: getBool("ROUTING_PAYSTACK_TRANSFER_ENABLED", true),
		RoutingMonnifyTransferEnabled:  getBool("ROUTING_MONNIFY_TRANSFER_ENABLED", false),
		RoutingPaystackVerified:        getBool("ROUTING_PAYSTACK_VERIFIED", true),
		RoutingMonnifyVerified:         getBool("ROUTING_MONNIFY_VERIFIED", false),
		RoutingPaystackFeeKobo:         getInt64("PAYSTACK_TRANSFER_FEE_KOBO", 0),
		RoutingMonnifyFeeKobo:          getInt64("MONNIFY_TRANSFER_FEE_KOBO", 0),
		RoutingSandboxOnly:             getBool("ROUTING_SANDBOX_ONLY", false),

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
	c.MonnifyEnabled = c.MonnifyAPIKey != "" && c.MonnifySecretKey != "" && c.MonnifyContractCode != ""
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
	if c.IsProduction() && c.BaseURL != "" && !strings.HasPrefix(c.BaseURL, "https://") {
		problems = append(problems, "BASE_URL must use https in production")
	}
	switch c.EmailProvider {
	case "log", "smtp", "resend", "brevo":
	default:
		problems = append(problems, "EMAIL_PROVIDER must be one of log, smtp, resend, brevo")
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
	if c.EmailProvider == "brevo" && c.BrevoAPIKey == "" {
		problems = append(problems, "BREVO_API_KEY is required when EMAIL_PROVIDER=brevo")
	}
	if c.MonnifyEnabled {
		if c.MonnifyContractCode == "" {
			problems = append(problems, "MONNIFY_CONTRACT_CODE is required when Monnify is enabled")
		}
		if c.IsProduction() {
			if strings.Contains(c.MonnifyBaseURL, "sandbox") && !c.SandboxAssessment {
				problems = append(problems, "MONNIFY_BASE_URL must not be the sandbox host in production (set SANDBOX_ASSESSMENT=true only for an explicitly sandbox assessment deployment)")
			}
			if c.MonnifyAllowUnsignedSandboxWebhooks {
				problems = append(problems, "MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS is not allowed in production")
			}
		}
		if c.SandboxAssessment && !strings.Contains(c.MonnifyBaseURL, "sandbox") {
			problems = append(problems, "MONNIFY_BASE_URL must be the sandbox host when SANDBOX_ASSESSMENT=true (live endpoints are never allowed in sandbox assessment mode)")
		}
	}
	if c.PaymentProvider == "monnify" && !c.MonnifyEnabled {
		problems = append(problems, "PAYMENT_PROVIDER=monnify requires MONNIFY_API_KEY, MONNIFY_SECRET_KEY and MONNIFY_CONTRACT_CODE")
	}
	// Routing validation fails safely: ambiguous or unsafe routing
	// configuration is a startup error rather than a silent bypass.
	if c.RoutingPrimaryProvider == "" {
		problems = append(problems, "ROUTING_PRIMARY_PROVIDER is required")
	}
	if c.RoutingSecondaryProvider == "" {
		problems = append(problems, "ROUTING_SECONDARY_PROVIDER is required")
	}
	if c.RoutingPrimaryProvider == c.RoutingSecondaryProvider {
		problems = append(problems, "ROUTING_PRIMARY_PROVIDER and ROUTING_SECONDARY_PROVIDER must differ")
	}
	if c.RoutingMaxFailoverAttempts < 0 || c.RoutingMaxFailoverAttempts > 2 {
		problems = append(problems, "ROUTING_MAX_FAILOVER_ATTEMPTS must be between 0 and 2")
	}
	if c.RoutingFundingFreshness <= 0 {
		problems = append(problems, "ROUTING_FUNDING_FRESHNESS must be positive")
	}
	if c.RoutingDecisionTimeout <= 0 {
		problems = append(problems, "ROUTING_DECISION_TIMEOUT must be positive")
	}
	if c.RoutingRecoveryStablePeriod < 0 {
		problems = append(problems, "ROUTING_RECOVERY_STABLE_PERIOD must not be negative")
	}
	if c.RoutingMinFundingBufferKobo < 0 || c.RoutingPaystackMinBufferKobo < 0 || c.RoutingMonnifyMinBufferKobo < 0 {
		problems = append(problems, "provider minimum funding buffers must not be negative")
	}
	if c.RoutingPaystackFeeKobo < 0 || c.RoutingMonnifyFeeKobo < 0 {
		problems = append(problems, "provider transfer fees must not be negative")
	}
	if c.RoutingAutoFailoverEnabled && !c.RoutingRequireVerification {
		problems = append(problems, "ROUTING_REQUIRE_PROVIDER_VERIFICATION must be true when automatic failover is enabled")
	}
	if c.RoutingAutoFailoverEnabled && c.RoutingSandboxOnly && c.IsProduction() {
		problems = append(problems, "ROUTING_SANDBOX_ONLY cannot be combined with automatic failover in production")
	}
	if c.KYCProvider != "bytid" {
		problems = append(problems, "KYC_PROVIDER must be 'bytid'")
	}
	if c.IsProduction() && len(c.KYCIdentityHMACKey) < 32 {
		problems = append(problems, "KYC_IDENTITY_HMAC_KEY must be set (>=32 chars; generate locally with openssl rand -hex 32) in production")
	}
	if c.IsProduction() && len(c.SalarySenderHMACKey) < 32 {
		problems = append(problems, "SALARY_SENDER_HMAC_KEY must be set (>=32 chars; generate locally with openssl rand -hex 32) in production")
	}
	for _, entry := range strings.Split(c.SalarySenderHMACPreviousKeys, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ver, material, ok := strings.Cut(entry, ":")
		if !ok || strings.TrimSpace(ver) == "" || len(strings.TrimSpace(material)) < 32 {
			problems = append(problems, "SALARY_SENDER_HMAC_PREVIOUS_KEYS entries must be 'vN:<material>=32 chars>'")
			break
		}
	}
	if c.BytidAPIKey != "" && !strings.HasPrefix(c.BytidAPIKey, "uvk_test_") && !strings.HasPrefix(c.BytidAPIKey, "uvk_live_") {
		problems = append(problems, "BYTID_API_KEY must be a Bytid API key (uvk_test_… for sandbox or uvk_live_… for live)")
	}
	// Sandbox assessment mode accepts sandbox credentials ONLY: a live
	// key can never be used while the explicit opt-in is set. (Paystack
	// and Bytid share one API host between test/live, so the key prefix
	// is the sandbox/live selector; Monnify is selected by base URL.)
	if c.SandboxAssessment && c.PaystackSecretKey != "" && !strings.HasPrefix(c.PaystackSecretKey, "sk_test_") {
		problems = append(problems, "PAYSTACK_SECRET_KEY must be a test key (sk_test_...) when SANDBOX_ASSESSMENT=true")
	}
	if c.SandboxAssessment && c.BytidAPIKey != "" && !strings.HasPrefix(c.BytidAPIKey, "uvk_test_") {
		problems = append(problems, "BYTID_API_KEY must be a sandbox key (uvk_test_...) when SANDBOX_ASSESSMENT=true")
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
