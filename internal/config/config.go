// Package config loads and validates PaySplit configuration from the
// environment. Secrets never have usable production defaults.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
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
	// Phase 20 operational monitoring (all optional; enabling a directory
	// requires its threshold to be explicitly set and positive).
	BackupDir           string
	BackupMaxAge        time.Duration
	BackupSigningPubKey string
	AuditAnchorDir      string
	AuditAnchorMaxLag   time.Duration
	AuditAnchorEnvID    string
	// AuditAnchorEnforceSuspend: when true, a failed/stale audit anchor
	// durably suspends automatic distribution (resume stays manual
	// maker-checker; never auto-resumed). Default false = alert-only.
	AuditAnchorEnforceSuspend bool
	// Final acceptance §A: deployment-side signed recovery activation.
	// Both are REQUIRED in production (fail-closed boot otherwise): a
	// restored database's own cleared flag is never sufficient evidence.
	RecoveryActivationFile   string
	RecoveryActivationPubKey string
	AutoMigrate              bool
	RequestTimeout           time.Duration

	JWTSecret     string
	JWTIssuer     string
	JWTAudience   string
	AccessTTL     time.Duration
	RefreshTTL    time.Duration
	RefreshPepper string

	EmailVerificationRequired bool
	// WebAuthn relying-party configuration (Phase 15). RP ID must be the
	// registrable domain of the serving origin; no production default is
	// invented (empty + production + WebAuthn enabled = startup error via
	// MFA validation below when factors are used; TOTP-only deployments
	// may leave these empty).
	WebAuthnRPID          string
	WebAuthnRPDisplayName string
	WebAuthnRPOrigins     []string
	// MFARequiredForPrivileged: privileged roles (security_admin,
	// finance_ops holders) must hold AAL2 sessions. Default false in dev;
	// production validation requires explicit true OR documented opt-out.
	MFARequiredForPrivileged bool
	// PayloadRetentionEnabled permits destructive raw-payload purges
	// (Phase 12). Default false: retention jobs must not delete until
	// legal-hold/dispute policy is approved by the maintainer.
	PayloadRetentionEnabled bool
	PasswordMinLength       int

	PaymentProvider               string
	PaystackEnabled               bool
	PaystackSecretKey             string
	PaystackBaseURL               string
	PaystackWebhookSecret         string // whsec_ signing secret (new header scheme); empty = legacy-only
	PaystackWebhookSecretPrevious string // previous whsec_ during rotation overlap
	PaystackWebhookSigningMode    string // legacy|dual|modern (default dual)
	PaystackPreferredBank         string

	MonnifyEnabled                      bool
	MonnifyAPIKey                       string
	MonnifySecretKey                    string
	MonnifySecretKeyPrevious            string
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

	BytidEnabled               bool
	BytidAPIKey                string
	BytidBaseURL               string
	BytidWebhookSecret         string
	BytidWebhookSecretPrevious string

	EmailProvider string
	EmailFrom     string
	SMTPHost      string
	SMTPPort      int
	SMTPUsername  string
	SMTPPassword  string
	ResendAPIKey  string
	BrevoAPIKey   string

	CORSAllowedOrigins []string

	// TrustedProxyCIDRs lists reverse-proxy networks whose
	// X-Forwarded-For header may be trusted for client IP attribution.
	// Empty (default) trusts no proxy: RemoteAddr always wins.
	TrustedProxyCIDRs []string

	// DataEncryptionKeys is the Phase 12 field-encryption keyring:
	// "kid:<base64-32-byte-key>" entries, comma-separated. Keys must be
	// distinct from every other secret (validated in production).
	DataEncryptionKeys       string
	DataEncryptionCurrentKID string

	RateLimitRPS   float64
	RateLimitBurst int

	WorkerConcurrency        int
	WorkerPollInterval       time.Duration
	WorkerLeaseDuration      time.Duration
	WorkerHeartbeatInterval  time.Duration
	WorkerDrainTimeout       time.Duration
	JobMaxAttempts           int
	SchedulerInterval        time.Duration
	IntegrityMonitorMode     string
	IntegrityMonitorInterval time.Duration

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

		DatabaseURL: os.Getenv("DATABASE_URL"),
		// Pre-conversion range guard (final acceptance §E): values
		// outside int32-safe bounds are mapped to -1/-2 sentinels that
		// validate() rejects, so an oversized env value can never wrap
		// through the int32 conversion into an accepted small value.
		DBMaxConns:                int32(dbConnsValue("DB_MAX_CONNS", 10, 10000)), // #nosec G115 -- pre-conversion range guard above + validate() below
		DBMinConns:                int32(dbConnsValue("DB_MIN_CONNS", 1, 10000)),  // #nosec G115 -- pre-conversion range guard above + validate() below
		DBStatementTimeout:        getDuration("DB_STATEMENT_TIMEOUT", 30*time.Second),
		WorkerJobTimeout:          getDuration("WORKER_JOB_TIMEOUT", 10*time.Minute),
		OpsAlertWebhookURL:        os.Getenv("OPS_ALERT_WEBHOOK_URL"),
		BackupDir:                 os.Getenv("BACKUP_DIR"),
		BackupMaxAge:              getDuration("BACKUP_MAX_AGE", 0),
		BackupSigningPubKey:       os.Getenv("BACKUP_SIGNING_PUBKEY"),
		AuditAnchorDir:            os.Getenv("AUDIT_ANCHOR_DIR"),
		AuditAnchorMaxLag:         getDuration("AUDIT_ANCHOR_MAX_LAG", 0),
		AuditAnchorEnvID:          os.Getenv("AUDIT_ANCHOR_ENV_ID"),
		AuditAnchorEnforceSuspend: getBool("AUDIT_ANCHOR_ENFORCE_SUSPEND", false),
		RecoveryActivationFile:    os.Getenv("RECOVERY_ACTIVATION_FILE"),
		RecoveryActivationPubKey:  os.Getenv("RECOVERY_ACTIVATION_PUBKEY"),
		AutoMigrate:               getBool("AUTO_MIGRATE", true),
		RequestTimeout:            getDuration("REQUEST_TIMEOUT", 30*time.Second),

		JWTSecret:     os.Getenv("JWT_SECRET"),
		JWTIssuer:     getenv("JWT_ISSUER", "paysplit"),
		JWTAudience:   getenv("JWT_AUDIENCE", "paysplit-api"),
		AccessTTL:     getDuration("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTTL:    getDuration("REFRESH_TOKEN_TTL", 30*24*time.Hour),
		RefreshPepper: os.Getenv("REFRESH_TOKEN_PEPPER"),

		EmailVerificationRequired: getBool("EMAIL_VERIFICATION_REQUIRED", false),
		WebAuthnRPID:              os.Getenv("WEBAUTHN_RP_ID"),
		WebAuthnRPDisplayName:     getenv("WEBAUTHN_RP_NAME", "PaySplit"),
		WebAuthnRPOrigins:         splitCSV(os.Getenv("WEBAUTHN_RP_ORIGINS")),
		MFARequiredForPrivileged:  getBool("MFA_REQUIRED_FOR_PRIVILEGED", false),
		PasswordMinLength:         getInt("PASSWORD_MIN_LENGTH", 10),

		PaymentProvider:               getenv("PAYMENT_PROVIDER", "paystack"),
		PaystackSecretKey:             os.Getenv("PAYSTACK_SECRET_KEY"),
		PaystackBaseURL:               getenv("PAYSTACK_BASE_URL", "https://api.paystack.co"),
		PaystackWebhookSecret:         os.Getenv("PAYSTACK_WEBHOOK_SECRET"),
		PaystackWebhookSecretPrevious: os.Getenv("PAYSTACK_WEBHOOK_SECRET_PREVIOUS"),
		PaystackWebhookSigningMode:    os.Getenv("PAYSTACK_WEBHOOK_SIGNING_MODE"), // empty = dual (non-production default)
		// Optional: when empty, Paystack chooses an available bank for the
		// dedicated account. Never default to a specific bank.
		PaystackPreferredBank: os.Getenv("PAYSTACK_PREFERRED_BANK"),

		MonnifyAPIKey:                       os.Getenv("MONNIFY_API_KEY"),
		MonnifySecretKey:                    os.Getenv("MONNIFY_SECRET_KEY"),
		MonnifySecretKeyPrevious:            os.Getenv("MONNIFY_SECRET_KEY_PREVIOUS"),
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

		KYCProvider:                getenv("KYC_PROVIDER", "bytid"),
		BytidAPIKey:                os.Getenv("BYTID_API_KEY"),
		BytidBaseURL:               getenv("BYTID_BASE_URL", "https://api.bytid.com/v1"),
		BytidWebhookSecret:         os.Getenv("BYTID_WEBHOOK_SECRET"),
		BytidWebhookSecretPrevious: os.Getenv("BYTID_WEBHOOK_SECRET_PREVIOUS"),

		EmailProvider: strings.ToLower(strings.TrimSpace(getenv("EMAIL_PROVIDER", "log"))),
		EmailFrom:     getenv("EMAIL_FROM", "PaySplit <no-reply@paysplit.local>"),
		SMTPHost:      os.Getenv("SMTP_HOST"),
		SMTPPort:      getInt("SMTP_PORT", 587),
		SMTPUsername:  os.Getenv("SMTP_USERNAME"),
		SMTPPassword:  os.Getenv("SMTP_PASSWORD"),
		ResendAPIKey:  os.Getenv("RESEND_API_KEY"),
		BrevoAPIKey:   os.Getenv("BREVO_API_KEY"),

		CORSAllowedOrigins: splitCSV(getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:8080")),
		TrustedProxyCIDRs:  splitCSV(os.Getenv("TRUSTED_PROXY_CIDRS")),

		PayloadRetentionEnabled: getBool("PAYLOAD_RETENTION_ENABLED", false),

		DataEncryptionKeys:       os.Getenv("DATA_ENCRYPTION_KEYS"),
		DataEncryptionCurrentKID: getenv("DATA_ENCRYPTION_CURRENT_KID", "v1"),

		RateLimitRPS:   getFloat("RATE_LIMIT_RPS", 20),
		RateLimitBurst: getInt("RATE_LIMIT_BURST", 40),

		WorkerConcurrency:        getInt("WORKER_CONCURRENCY", 4),
		WorkerPollInterval:       getDuration("WORKER_POLL_INTERVAL", time.Second),
		WorkerLeaseDuration:      getDuration("WORKER_LEASE_DURATION", time.Minute),
		WorkerHeartbeatInterval:  getDuration("WORKER_HEARTBEAT_INTERVAL", 20*time.Second),
		WorkerDrainTimeout:       getDuration("WORKER_DRAIN_TIMEOUT", 30*time.Second),
		JobMaxAttempts:           getInt("JOB_MAX_ATTEMPTS", 5),
		SchedulerInterval:        getDuration("SCHEDULER_INTERVAL", 30*time.Second),
		IntegrityMonitorMode:     getenv("INTEGRITY_MONITOR_MODE", "observe"),
		IntegrityMonitorInterval: getDuration("INTEGRITY_MONITOR_INTERVAL", 15*time.Minute),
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
	// Phase 17: PAYSTACK_WEBHOOK_SECRET is a dedicated whsec_ signing
	// secret for the new Paystack-Signature scheme. Empty means that
	// scheme is not configured and only the legacy header (keyed by
	// the API secret key, per provider protocol) is accepted. It is
	// never silently defaulted to the API secret.
	c.MonnifyEnabled = c.MonnifyAPIKey != "" && c.MonnifySecretKey != "" && c.MonnifyContractCode != ""
	c.BytidEnabled = c.BytidAPIKey != ""

	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// validHMACMaterial reports whether key material is usable: hex-encoded
// material must decode to >=32 bytes; non-hex material must be >=32 bytes
// raw (the fingerprint code accepts both forms, so validation mirrors it).
func validHMACMaterial(s string) bool {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil {
		return len(b) >= 32
	}
	return len([]byte(s)) >= 32
}

func isPlaceholderSecret(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(lower, "change-me") || lower == "changeme" || lower == "example" {
		return true
	}
	if len(s) > 0 && strings.Trim(s, s[:1]) == "" {
		return true // single repeated character
	}
	return false
}

func validatePreviousKeys(problems []string, varName, value string) []string {
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ver, material, ok := strings.Cut(entry, ":")
		if !ok || strings.TrimSpace(ver) == "" || !validHMACMaterial(material) {
			return append(problems, varName+" entries must be 'vN:<material>' with >=32 bytes of material (hex or raw)")
		}
	}
	return problems
}

func (c *Config) validate() error {
	var problems []string
	switch c.Env {
	case "development", "test", "staging", "production":
	default:
		problems = append(problems, "APP_ENV must be one of development, test, staging, production")
	}
	if c.IsProduction() && c.WebAuthnRPID == "" && len(c.WebAuthnRPOrigins) > 0 {
		problems = append(problems, "WEBAUTHN_RP_ORIGINS requires WEBAUTHN_RP_ID in production")
	}
	if c.WebAuthnRPID != "" && !c.IsProduction() && (c.WebAuthnRPID == "localhost" && len(c.WebAuthnRPOrigins) == 0) {
		// dev convenience only; production localhost RP is rejected below
	}
	if c.IsProduction() && c.WebAuthnRPID == "localhost" {
		problems = append(problems, "WEBAUTHN_RP_ID=localhost is not allowed in production")
	}
	if c.IsProduction() && c.WebAuthnRPID != "" && len(c.WebAuthnRPOrigins) == 0 {
		problems = append(problems, "WEBAUTHN_RP_ORIGINS is required in production when WEBAUTHN_RP_ID is set")
	}
	// Phase 15: production must not silently disable mandatory
	// privileged MFA. TOTP-only deployments may leave WebAuthn unset,
	// but privileged MFA enforcement itself is required.
	if c.IsProduction() && !c.MFARequiredForPrivileged {
		problems = append(problems, "MFA_REQUIRED_FOR_PRIVILEGED must be true in production (Phase 15 mandatory privileged MFA)")
	}
	// Phase 12 field-encryption keyring: required in production, format
	// and distinctness validated whenever configured. Values are never
	// echoed in errors.
	if c.DataEncryptionKeys != "" || c.IsProduction() {
		if c.DataEncryptionKeys == "" {
			problems = append(problems, "DATA_ENCRYPTION_KEYS is required in production")
		} else {
			seen := map[string]bool{}
			bad := false
			for _, entry := range strings.Split(c.DataEncryptionKeys, ",") {
				entry = strings.TrimSpace(entry)
				if entry == "" {
					continue
				}
				kid, material, ok := strings.Cut(entry, ":")
				kid = strings.TrimSpace(kid)
				if !ok || kid == "" || seen[kid] {
					bad = true
					break
				}
				seen[kid] = true
				var decoded []byte
				var derr error
				for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
					if decoded, derr = enc.DecodeString(strings.TrimSpace(material)); derr == nil {
						break
					}
				}
				if derr != nil || len(decoded) != 32 {
					bad = true
					break
				}
				if c.IsProduction() && (string(decoded) == c.JWTSecret || string(decoded) == c.RefreshPepper ||
					string(decoded) == c.KYCIdentityHMACKey || string(decoded) == c.SalarySenderHMACKey) {
					problems = append(problems, "DATA_ENCRYPTION_KEYS material must be distinct from JWT, pepper and HMAC secrets")
					bad = true
					break
				}
			}
			if bad {
				problems = append(problems, "DATA_ENCRYPTION_KEYS entries must be 'kid:<base64 key decoding to exactly 32 bytes>' with unique kids")
			}
			if c.DataEncryptionCurrentKID != "" && !seen[c.DataEncryptionCurrentKID] {
				problems = append(problems, "DATA_ENCRYPTION_CURRENT_KID must name a configured DATA_ENCRYPTION_KEYS kid")
			}
		}
	}
	for _, cidr := range c.TrustedProxyCIDRs {
		trimmed := strings.TrimSpace(cidr)
		if _, _, err := net.ParseCIDR(trimmed); err != nil {
			problems = append(problems, "TRUSTED_PROXY_CIDRS entries must be valid CIDRs")
			break
		}
		// Final acceptance §G: a catch-all trusted-proxy range makes
		// every client a "trusted proxy", so any client could spoof
		// X-Forwarded-For. Production requires explicit edge ranges.
		if c.IsProduction() && (trimmed == "0.0.0.0/0" || trimmed == "::/0") {
			problems = append(problems, "TRUSTED_PROXY_CIDRS must not contain a catch-all range (0.0.0.0/0 or ::/0) in production")
			break
		}
	}
	if c.IsProduction() {
		secrets := map[string]string{
			"JWT_SECRET":             c.JWTSecret,
			"REFRESH_TOKEN_PEPPER":   c.RefreshPepper,
			"KYC_IDENTITY_HMAC_KEY":  c.KYCIdentityHMACKey,
			"SALARY_SENDER_HMAC_KEY": c.SalarySenderHMACKey,
		}
		names := []string{"JWT_SECRET", "REFRESH_TOKEN_PEPPER", "KYC_IDENTITY_HMAC_KEY", "SALARY_SENDER_HMAC_KEY"}
		for _, name := range names {
			if v := secrets[name]; v != "" && isPlaceholderSecret(v) {
				problems = append(problems, name+" must not be a placeholder or repeated-character value in production")
			}
		}
		for i := 0; i < len(names); i++ {
			for j := i + 1; j < len(names); j++ {
				a, b := secrets[names[i]], secrets[names[j]]
				if a != "" && a == b {
					problems = append(problems, names[i]+" and "+names[j]+" must be distinct secrets in production")
				}
			}
		}
	}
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
	if c.IsProduction() && !validHMACMaterial(c.KYCIdentityHMACKey) {
		problems = append(problems, "KYC_IDENTITY_HMAC_KEY must be set (>=32 bytes; generate locally with openssl rand -hex 32) in production")
	}
	if c.IsProduction() && !validHMACMaterial(c.SalarySenderHMACKey) {
		problems = append(problems, "SALARY_SENDER_HMAC_KEY must be set (>=32 bytes; generate locally with openssl rand -hex 32) in production")
	}
	problems = validatePreviousKeys(problems, "SALARY_SENDER_HMAC_PREVIOUS_KEYS", c.SalarySenderHMACPreviousKeys)
	problems = validatePreviousKeys(problems, "KYC_IDENTITY_HMAC_PREVIOUS_KEYS", c.KYCIdentityHMACPreviousKeys)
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
	if c.DBMaxConns < 1 || c.DBMaxConns > 10000 {
		problems = append(problems, "DB_MAX_CONNS must be between 1 and 10000")
	}
	if c.DBMinConns < 0 || c.DBMinConns > c.DBMaxConns {
		problems = append(problems, "DB_MIN_CONNS must be between 0 and DB_MAX_CONNS")
	}
	if c.WorkerConcurrency <= 0 {
		problems = append(problems, "WORKER_CONCURRENCY must be positive")
	}
	// Phase 20: monitoring directories require explicit positive thresholds
	// (no production intervals/lag bounds are invented by the software).
	if c.BackupDir != "" && c.BackupMaxAge <= 0 {
		problems = append(problems, "BACKUP_MAX_AGE must be positive when BACKUP_DIR is set")
	}
	if c.BackupDir != "" && c.BackupSigningPubKey == "" {
		problems = append(problems, "BACKUP_SIGNING_PUBKEY must be set when BACKUP_DIR is set (manifest freshness is authenticated, never mtime-trusted)")
	}
	if c.AuditAnchorDir != "" && c.AuditAnchorMaxLag <= 0 {
		problems = append(problems, "AUDIT_ANCHOR_MAX_LAG must be positive when AUDIT_ANCHOR_DIR is set")
	}
	if c.AuditAnchorEnvID == "" {
		c.AuditAnchorEnvID = c.Env
	}
	if c.IsProduction() && (c.RecoveryActivationFile == "" || c.RecoveryActivationPubKey == "") {
		problems = append(problems, "RECOVERY_ACTIVATION_FILE and RECOVERY_ACTIVATION_PUBKEY must be set in production (independent recovery activation boundary)")
	}
	if c.IntegrityMonitorMode != "observe" && c.IntegrityMonitorMode != "enforce" {
		problems = append(problems, "INTEGRITY_MONITOR_MODE must be observe or enforce")
	}
	if c.IntegrityMonitorInterval <= 0 {
		problems = append(problems, "INTEGRITY_MONITOR_INTERVAL must be positive")
	}
	// Phase 17: provider endpoint + signing-secret validation.
	// Production provider calls must be HTTPS with a well-formed host
	// and no embedded credentials; previous signing secrets must not
	// equal current secrets (rotation hygiene, values never echoed).
	if c.IsProduction() {
		for _, ep := range []struct{ name, raw string }{
			{"PAYSTACK_BASE_URL", c.PaystackBaseURL},
			{"MONNIFY_BASE_URL", c.MonnifyBaseURL},
			{"BYTID_BASE_URL", c.BytidBaseURL},
		} {
			if ep.raw != "" && !providerHTTPSURL(ep.raw) {
				problems = append(problems, ep.name+" must be a well-formed https:// URL with a host and no userinfo/fragment in production")
			}
		}
		if c.PaystackWebhookSecret != "" && !strings.HasPrefix(c.PaystackWebhookSecret, "whsec_") {
			problems = append(problems, "PAYSTACK_WEBHOOK_SECRET must be a whsec_ signing secret in production (legacy header uses PAYSTACK_SECRET_KEY)")
		}
		if c.PaystackWebhookSecretPrevious != "" && !strings.HasPrefix(c.PaystackWebhookSecretPrevious, "whsec_") {
			problems = append(problems, "PAYSTACK_WEBHOOK_SECRET_PREVIOUS must be a whsec_ signing secret in production")
		}
	}
	for _, ep := range []struct{ name, raw string }{
		{"PAYSTACK_BASE_URL", c.PaystackBaseURL},
		{"MONNIFY_BASE_URL", c.MonnifyBaseURL},
		{"BYTID_BASE_URL", c.BytidBaseURL},
	} {
		if ep.raw != "" {
			if u, uerr := url.Parse(ep.raw); uerr != nil || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
				problems = append(problems, ep.name+" must be a well-formed http(s) URL without userinfo or fragment")
			}
		}
	}
	if c.PaystackWebhookSecretPrevious != "" && c.PaystackWebhookSecretPrevious == c.PaystackWebhookSecret {
		problems = append(problems, "PAYSTACK_WEBHOOK_SECRET_PREVIOUS must differ from PAYSTACK_WEBHOOK_SECRET")
	}
	if c.MonnifySecretKeyPrevious != "" && c.MonnifySecretKeyPrevious == c.MonnifySecretKey {
		problems = append(problems, "MONNIFY_SECRET_KEY_PREVIOUS must differ from MONNIFY_SECRET_KEY")
	}
	switch c.PaystackWebhookSigningMode {
	case "legacy", "dual", "modern":
	case "":
		if c.IsProduction() {
			problems = append(problems, "PAYSTACK_WEBHOOK_SIGNING_MODE must be explicitly set in production (legacy, dual, or modern); omitted mode must not silently select a verification policy")
		}
	default:
		problems = append(problems, "PAYSTACK_WEBHOOK_SIGNING_MODE must be one of legacy, dual, modern")
	}
	// Production provider endpoints are allowlisted by host: credentials
	// must never be forwardable to an arbitrary public HTTPS endpoint
	// through a configuration value.
	if c.IsProduction() {
		for _, ep := range []struct {
			name, raw string
			hosts     []string
		}{
			{"PAYSTACK_BASE_URL", c.PaystackBaseURL, []string{"api.paystack.co"}},
			{"MONNIFY_BASE_URL", c.MonnifyBaseURL, []string{"api.monnify.com", "sandbox.monnify.com"}},
			{"BYTID_BASE_URL", c.BytidBaseURL, []string{"api.bytid.com"}},
		} {
			if ep.raw == "" {
				continue
			}
			u, uerr := url.Parse(ep.raw)
			if uerr != nil {
				continue // already reported by shape checks
			}
			ok := false
			for _, hst := range ep.hosts {
				if strings.EqualFold(u.Hostname(), hst) {
					ok = true
				}
			}
			if !ok {
				problems = append(problems, ep.name+" host is not an approved production provider endpoint")
			}
		}
	}
	if c.PaystackWebhookSigningMode == "modern" && c.PaystackWebhookSecret == "" {
		problems = append(problems, "PAYSTACK_WEBHOOK_SECRET is required when PAYSTACK_WEBHOOK_SIGNING_MODE=modern (modern-only verification cannot fall back to the API secret)")
	}
	if c.BytidWebhookSecretPrevious != "" && c.BytidWebhookSecretPrevious == c.BytidWebhookSecret {
		problems = append(problems, "BYTID_WEBHOOK_SECRET_PREVIOUS must differ from BYTID_WEBHOOK_SECRET")
	}
	// Phase 19 §21 / final acceptance §A: production database transport
	// must be *authenticated* TLS. Only sslmode=verify-full validates
	// both the certificate chain and the expected server identity
	// (pgx sets ServerName=<host>, InsecureSkipVerify=false).
	// sslmode=require encrypts but sets InsecureSkipVerify=true (any
	// certificate is accepted; identity is never verified), verify-ca validates the
	// chain but not the hostname, and pgx's default (absent/prefer)
	// silently allows downgrade — none of those are authenticated TLS,
	// so none are accepted in production. Duplicate sslmode/ssl* keys
	// are rejected outright: pgx honors the LAST occurrence while
	// url.Values.Get returns the first, so a duplicated key could make
	// the validator and the driver disagree (verified empirically).
	if c.IsProduction() {
		problems = append(problems, ValidateDatabaseURLTLS(c.DatabaseURL)...)
	}
	if len(problems) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(problems, "; "))
	}
	return nil
}

// ValidateDatabaseURLTLS returns production database-TLS problems for a raw
// DATABASE_URL (checkpoint condition A): only a single
// sslmode=verify-full (chain + server-identity verification) is accepted.
// Exported so operator CLIs that read DATABASE_URL directly (e.g.
// cmd/rbac-bootstrap with migrator credentials) enforce exactly the same
// gate as config.Load instead of bypassing it.
func ValidateDatabaseURLTLS(raw string) []string {
	u, uerr := url.Parse(raw)
	if uerr != nil {
		return []string{"DATABASE_URL is not a valid URL"}
	}
	// Keyword-form DSNs ("host=x sslmode=...") have no URL query and fail
	// the sslmode check below — fail closed rather than guess a dialect.
	counts := map[string]int{}
	for pair := range strings.SplitSeq(u.RawQuery, "&") {
		k, _, _ := strings.Cut(pair, "=")
		if k != "" {
			counts[k]++
		}
	}
	for _, k := range []string{"sslmode", "sslrootcert", "sslcert", "sslkey", "sslsni"} {
		if counts[k] > 1 {
			return []string{"DATABASE_URL must not repeat sslmode/ssl* parameters in production"}
		}
	}
	if u.Query().Get("sslmode") != "verify-full" {
		return []string{"DATABASE_URL must set sslmode=verify-full in production (authenticated TLS: certificate chain + server identity)"}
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

// dbConnsValue bounds a pool-size env value BEFORE int32 conversion:
// negative inputs map to -1 and oversized inputs to maxAbs+1, both of
// which validate() rejects — so no input can wrap into acceptance.
func dbConnsValue(key string, fallback, maxAbs int) int {
	n := getInt(key, fallback)
	if n < 0 {
		return -1
	}
	if n > maxAbs {
		return maxAbs + 1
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

// providerHTTPSURL reports whether raw is a well-formed https URL
// with a host and no userinfo/fragment (Phase 17 endpoint policy).
func providerHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return true
}
