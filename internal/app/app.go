// Package app is the composition root shared by the API and worker binaries.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/audit"
	"github.com/Podugboch/PaySplit/internal/auth"
	"github.com/Podugboch/PaySplit/internal/beneficiary"
	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/notification"
	"github.com/Podugboch/PaySplit/internal/opsalerts"
	"github.com/Podugboch/PaySplit/internal/payment"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payment/monnify"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/payment/routing"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/resilience"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/scheduler"
	"github.com/Podugboch/PaySplit/internal/split"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/Podugboch/PaySplit/internal/wallet"
	"github.com/Podugboch/PaySplit/internal/webhook"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/Podugboch/PaySplit/migrations"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// App holds every wired service and the HTTP router.
type App struct {
	Config          *config.Config
	Log             *slog.Logger
	DB              *database.DB
	Router          http.Handler
	Queue           *worker.Queue
	Payout          *payout.Service
	Scheduler       *scheduler.Service
	SchedulerRepo   *scheduler.Repository
	Notifications   *notification.Service
	Webhooks        *webhook.Service
	MonnifyWebhooks *webhook.MonnifyService
	Wallets         *wallet.Service
	RateLimiter     *middleware.DBRateLimiter
	Gateway         *gateway.Registry
	Breakers        *resilience.Breakers
	ProviderHealth  *resilience.HealthMonitor
	Metrics         *resilience.Metrics
	RoutingEngine   *routing.Engine
	RoutingRepo     *routing.Repository
	OpsAlerts       *opsalerts.Store
	SalaryID        *salaryid.Service
}

// New opens the database, migrates it, wires services and builds the router.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger) (*App, error) {
	db, err := database.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, cfg.DBStatementTimeout)
	if err != nil {
		return nil, err
	}
	if cfg.AutoMigrate {
		if err := database.Migrate(ctx, cfg.DatabaseURL, migrations.FS); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate database: %w", err)
		}
		log.Info("database migrations applied")
	}
	if err := ledger.SeedSystemAccounts(ctx, db.Pool); err != nil {
		db.Close()
		return nil, fmt.Errorf("seed ledger accounts: %w", err)
	}

	// Repositories.
	userRepo := user.NewRepository()
	authRepo := auth.NewRepository()
	kycRepo := kyc.NewRepository()
	walletRepo := wallet.NewRepository()
	beneficiaryRepo := beneficiary.NewRepository()
	splitRuleRepo := split.NewRuleRepository()
	splitExecRepo := split.NewExecutionRepository()
	payoutRepo := payout.NewRepository()
	webhookRepo := webhook.NewRepository()
	schedulerRepo := scheduler.NewRepository()
	notificationRepo := notification.NewRepository()

	// Providers. Payment providers are registered in a provider-neutral
	// gateway registry; Paystack is the default and only real provider. The
	// adapter is wrapped with per-operation circuit breakers, retries for
	// read-only calls, health tracking and metrics.
	paystackClient := paystack.NewClient(cfg.PaystackBaseURL, cfg.PaystackSecretKey,
		&http.Client{Timeout: cfg.ProviderRequestTimeout})
	paystackAdapter := paystack.NewAdapter(paystackClient)
	metrics := resilience.NewMetrics()
	// Phase 7: circuit-breaker state shared across instances via PostgreSQL.
	breakerStore := resilience.NewPGStore(db.Pool)
	providerHealth := resilience.NewHealthMonitor(cfg.ProviderHealthCacheTTL, cfg.ProviderHealthTimeout)
	resilientPaystack := gateway.NewResilientProvider(paystackAdapter, gateway.ResilientConfig{
		BreakerFailureThreshold: cfg.BreakerFailureThreshold,
		BreakerSuccessThreshold: cfg.BreakerSuccessThreshold,
		BreakerRecoveryPeriod:   cfg.BreakerRecoveryPeriod,
		BreakerHalfOpenMax:      cfg.BreakerHalfOpenMax,
		RetryMaxAttempts:        cfg.RetryMaxAttempts,
		RetryInitialDelay:       cfg.RetryInitialDelay,
		RetryMaxDelay:           cfg.RetryMaxDelay,
		RetryMaxTotal:           cfg.RetryMaxTotal,
		RetryBudget:             cfg.RetryBudget,
		JitterFraction:          0.2,
		BreakerStore:            breakerStore,
	}, metrics, func(from, to resilience.BreakerState, reason string) {
		log.Warn("circuit_breaker_transition", "provider", paystack.ProviderName, "from", from, "to", to, "reason", reason)
	})
	gatewayRegistry := gateway.NewRegistry(cfg.PaymentProvider)
	if err := gatewayRegistry.Register(resilientPaystack); err != nil {
		db.Close()
		return nil, err
	}
	// Secondary provider: registered only when credentials are configured.
	// Paystack stays the default; there is no automatic failover.
	var monnifyAdapter *monnify.Adapter
	var resilientMonnify *gateway.ResilientProvider
	var monnifyClient *monnify.Client
	var monnifyWebhooks gateway.WebhookVerifier
	var monnifyNormalizer gateway.WebhookNormalizer
	var monnifyTransactions gateway.TransactionService
	if cfg.MonnifyEnabled {
		monnifyClient = monnify.NewClient(monnify.Config{
			BaseURL: cfg.MonnifyBaseURL, APIKey: cfg.MonnifyAPIKey, SecretKey: cfg.MonnifySecretKey,
			ContractCode: cfg.MonnifyContractCode, SourceAccountNumber: cfg.MonnifySourceAccount,
			HTTPClient:                   &http.Client{Timeout: cfg.ProviderRequestTimeout},
			AllowUnsignedSandboxWebhooks: cfg.MonnifyAllowUnsignedSandboxWebhooks,
			Production:                   cfg.IsProduction(),
			MFAEnabled:                   cfg.MonnifyMFAEnabled,
		})
		monnifyAdapter = monnify.NewAdapter(monnifyClient)
		resilientMonnify = gateway.NewResilientProvider(monnifyAdapter, gateway.ResilientConfig{
			BreakerFailureThreshold: cfg.BreakerFailureThreshold,
			BreakerSuccessThreshold: cfg.BreakerSuccessThreshold,
			BreakerRecoveryPeriod:   cfg.BreakerRecoveryPeriod,
			BreakerHalfOpenMax:      cfg.BreakerHalfOpenMax,
			RetryMaxAttempts:        cfg.RetryMaxAttempts,
			RetryInitialDelay:       cfg.RetryInitialDelay,
			RetryMaxDelay:           cfg.RetryMaxDelay,
			RetryMaxTotal:           cfg.RetryMaxTotal,
			RetryBudget:             cfg.RetryBudget,
			JitterFraction:          0.2,
			BreakerStore:            breakerStore,
		}, metrics, func(from, to resilience.BreakerState, reason string) {
			log.Warn("circuit_breaker_transition", "provider", monnify.ProviderName, "from", from, "to", to, "reason", reason)
		})
		if err := gatewayRegistry.Register(resilientMonnify); err != nil {
			db.Close()
			return nil, err
		}
		monnifyWebhooks = resilientMonnify
		monnifyNormalizer = resilientMonnify
		monnifyTransactions = resilientMonnify
	}
	banks, err := gatewayRegistry.Banks(cfg.PaymentProvider)
	if err != nil {
		db.Close()
		return nil, err
	}
	// Beneficiary registration is provider-specific: Monnify has no
	// recipient-token concept, so with PAYMENT_PROVIDER=monnify the
	// beneficiary service is wired with a nil registrar and fails
	// explicitly at call time instead of preventing startup. Paystack
	// (the default) always provides registration.
	var beneficiaries gateway.BeneficiaryRegistrar
	if b, berr := gatewayRegistry.Beneficiaries(cfg.PaymentProvider); berr == nil {
		beneficiaries = b
	} else {
		log.Warn("beneficiary registration unavailable for configured provider", "provider", cfg.PaymentProvider, "error", berr)
	}
	virtualAccounts, err := gatewayRegistry.VirtualAccounts(cfg.PaymentProvider)
	if err != nil {
		db.Close()
		return nil, err
	}
	transactions, err := gatewayRegistry.Transactions(cfg.PaymentProvider)
	if err != nil {
		db.Close()
		return nil, err
	}
	webhookVerifier, err := gatewayRegistry.Webhooks(cfg.PaymentProvider)
	if err != nil {
		db.Close()
		return nil, err
	}
	bytidClient := kyc.NewBytidClient(cfg.BytidBaseURL, cfg.BytidAPIKey, nil)

	// Core services.
	ledgerSvc := ledger.NewService()
	walletSvc := wallet.NewService(db, walletRepo, ledgerSvc)

	hasher := auth.DefaultPasswordHasher()
	tokenManager := auth.NewTokenManager(cfg.JWTSecret, cfg.RefreshPepper, cfg.JWTIssuer, cfg.JWTAudience,
		cfg.AccessTTL, cfg.RefreshTTL)

	sender := buildSender(cfg, log)
	notificationSvc := notification.NewService(db, notificationRepo, sender, log, notification.Config{
		AppName: cfg.AppName, AppURL: cfg.BaseURL, From: cfg.EmailFrom,
	})

	authSvc := auth.NewService(db, userRepo, authRepo, hasher, tokenManager, notificationSvc, walletSvc, log,
		auth.ServiceConfig{PasswordMinLength: cfg.PasswordMinLength,
			EmailVerificationRequired: cfg.EmailVerificationRequired,
			AppName:                   cfg.AppName, BaseURL: cfg.BaseURL})

	kycLimits := kyc.Limits{}
	for i, t := range cfg.TierLimits {
		kycLimits.Tiers[i] = kyc.Limit{
			PayoutPerTransactionKobo: t.PayoutPerTransactionKobo,
			PayoutDailyKobo:          t.PayoutDailyKobo,
			DepositDailyKobo:         t.DepositDailyKobo,
		}
	}
	kycSvc := kyc.NewService(db, kycRepo, userRepo, bytidClient, notificationSvc, log, kycLimits, cfg.BytidWebhookSecret, kyc.ParseIdentityKeys(cfg.KYCIdentityHMACKeyVersion, cfg.KYCIdentityHMACKey, cfg.KYCIdentityHMACPreviousKeys))

	beneficiarySvc := beneficiary.NewService(db, beneficiaryRepo, banks, beneficiaries)

	ruleSvc := split.NewRuleService(db, splitRuleRepo, beneficiaryRepo)
	execSvc := split.NewExecutionService(db, splitRuleRepo, splitExecRepo, walletSvc)

	queue := worker.NewQueue()
	var transferProvider gateway.TransferService
	if paystackClient.Enabled() {
		transferProvider, err = gatewayRegistry.Transfers(cfg.PaymentProvider)
		if err != nil {
			db.Close()
			return nil, err
		}
	}
	// Phase 6 routing. Disabled by default; the engine additionally gates
	// every secondary selection on verification, funding, bank mapping,
	// circuit and health, so enabling the flag alone can never route real
	// money to an unverified provider.
	routingRepo := routing.NewRepository()
	primaryProvider := cfg.RoutingPrimaryProvider
	if primaryProvider == "" {
		primaryProvider = paystack.ProviderName
	}
	secondaryProvider := cfg.RoutingSecondaryProvider
	if secondaryProvider == "" {
		secondaryProvider = monnify.ProviderName
	}
	routingEngine := routing.NewEngine(routing.Config{
		Enabled: cfg.RoutingAutoFailoverEnabled, PrimaryProvider: primaryProvider,
		SecondaryProvider: secondaryProvider, SecondaryPriority: cfg.RoutingSecondaryPriority,
		MaxFailoverAttempts: cfg.RoutingMaxFailoverAttempts, FundingFreshness: cfg.RoutingFundingFreshness,
		DecisionTimeout: cfg.RoutingDecisionTimeout, RecoveryStablePeriod: cfg.RoutingRecoveryStablePeriod,
		RequireVerification: cfg.RoutingRequireVerification, SandboxOnly: cfg.RoutingSandboxOnly,
	})
	transferProviders := map[string]gateway.TransferService{}
	if transferProvider != nil {
		transferProviders[cfg.PaymentProvider] = transferProvider
	}
	if resilientMonnify != nil {
		if ts, terr := gatewayRegistry.Transfers(monnify.ProviderName); terr == nil {
			transferProviders[monnify.ProviderName] = ts
		}
	}
	balanceCache := newProviderBalanceCache()
	describe := func(ctx context.Context) ([]routing.Descriptor, error) {
		return buildRoutingDescriptors(ctx, routingDescriptorDeps{
			cfg: cfg, registry: gatewayRegistry, health: providerHealth,
			paystack: resilientPaystack, monnify: resilientMonnify,
			paystackConfigured: paystackClient.Enabled(), repo: routingRepo, db: db,
			primary: primaryProvider, secondary: secondaryProvider,
			paystackClient: paystackClient, monnifyClient: monnifyClient, balances: balanceCache,
		})
	}
	// Deposit-discovery transaction services per provider (reconciliation):
	// Paystack time-window listing + Monnify per-reserved-account listing.
	depositProviders := map[string]gateway.TransactionService{}
	if psTx, perr := gatewayRegistry.Transactions(paystack.ProviderName); perr == nil {
		depositProviders[paystack.ProviderName] = psTx
	}
	if monnifyTransactions != nil {
		depositProviders[monnify.ProviderName] = monnifyTransactions
	}
	salaryID := salaryid.NewService(db, salaryid.ParseSenderKeys(cfg.SalarySenderHMACKeyVersion, cfg.SalarySenderHMACKey, cfg.SalarySenderHMACPreviousKeys))
	payoutSvc := payout.NewService(payout.Deps{
		DB: db, Repo: payoutRepo, Users: userRepo, Beneficiaries: beneficiaryRepo,
		Wallets: walletSvc, Ledger: ledgerSvc, SplitExec: execSvc, SplitRepo: splitExecRepo,
		Notifications: notificationSvc, Provider: transferProvider, Deposits: transactions, Queue: queue,
		Limits: kycLimits, Log: log,
		Providers: transferProviders, DepositProviders: depositProviders, Router: routingEngine, RoutingRepo: routingRepo,
		RouteDescriptors: describe, DefaultProvider: primaryProvider,
		SalaryID: salaryID, AutoDistributionSuspended: cfg.AutoDistributionSuspended,
	})

	webhookSvc := webhook.NewService(db, webhookRepo, payoutSvc, userRepo, queue, webhookVerifier, transactions, cfg.JobMaxAttempts, log)
	schedulerSvc := scheduler.NewService(db, schedulerRepo, queue, log)
	paymentSvc := payment.NewService(db, virtualAccounts, cfg.PaystackPreferredBank, log)
	// Identity binding (KYC remediation): collection provisioning with a
	// BVN/NIN is accepted only when the supplied identity's fingerprint is
	// verifiably bound to THIS user (verified KYC record under any
	// configured HMAC key version). Fail-closed on any binder error.
	paymentSvc.WithIdentityBinder(func(ctx context.Context, userID uuid.UUID, identityType, number string) (bool, error) {
		owner, found, err := kycSvc.BoundIdentityOwner(ctx, identityType, number)
		if err != nil {
			return false, payment.ErrIdentityMismatch
		}
		return found && owner == userID, nil
	})
	paymentAdmin := payment.NewAdminHandler(db, gatewayRegistry, resilientPaystack.Breakers(), providerHealth, metrics)
	routingAdmin := routing.NewAdminHandler(db, routingRepo, routingEngine, routingDescriptorService{describe: describe})
	opsStore := opsalerts.New(db.Pool, cfg.OpsAlertWebhookURL, log)
	opsAdmin := opsalerts.NewHandler(opsStore)
	// F2: beneficiary creation/update records provider-specific bank
	// mappings verified through each provider's own bank list + account
	// resolution, making verified Monnify mappings available to routing
	// through normal application operations (no direct DB writes).
	if monnifyBanks, berr := gatewayRegistry.Banks(monnify.ProviderName); berr == nil {
		beneficiarySvc.WithMappingVerification(routingRepo, cfg.PaymentProvider, monnify.ProviderName, monnifyBanks)
	} else {
		beneficiarySvc.WithMappingVerification(routingRepo, cfg.PaymentProvider, "", nil)
	}

	// HTTP handlers.
	authHandler := auth.NewHandler(authSvc)
	userHandler := user.NewHandler(db, userRepo)
	walletHandler := wallet.NewHandler(walletSvc)
	beneficiaryHandler := beneficiary.NewHandler(beneficiarySvc)
	kycHandler := kyc.NewHandler(kycSvc)
	schedulerHandler := scheduler.NewHandler(schedulerSvc)
	webhookHandler := webhook.NewHandler(webhookSvc)
	var monnifyWebhookSvc *webhook.MonnifyService
	if monnifyAdapter != nil {
		monnifyWebhookSvc = webhook.NewMonnifyService(db, webhookRepo, queue, monnifyWebhooks, monnifyNormalizer,
			payoutSvc, monnifyTransactions, cfg.JobMaxAttempts, log)
	}
	monnifyWebhookHandler := webhook.NewMonnifyHandler(monnifyWebhookSvc)
	workerAdmin := worker.NewAdminHandler(db, queue)
	ledgerHandler := ledger.NewHandler(db, ledgerSvc)
	idem := middleware.NewIdempotency(db)
	splitHandler := split.NewHandler(ruleSvc, execSvc, payoutSvc, idem)
	payoutHandler := payout.NewHandler(payoutSvc, idem)
	payoutAdmin := payout.NewAdminHandler(db, payoutRepo)
	paymentHandler := payment.NewHandler(paymentSvc, userRepo, idem)
	salaryIDHandler := salaryid.NewHandler(salaryID, db, queue, notificationSvc)

	rateLimiter := middleware.NewDBRateLimiter(db.Pool, cfg.RateLimitRPS, cfg.RateLimitBurst)

	healthApp := &App{Config: cfg, DB: db, Gateway: gatewayRegistry, ProviderHealth: providerHealth, RoutingRepo: routingRepo, OpsAlerts: opsStore, SalaryID: salaryID}
	healthHandler := healthApp.AdminHealth

	router := chi.NewRouter()
	router.Use(middleware.RequestID)
	router.Use(middleware.Recover(log))
	router.Use(middleware.AccessLog(log))
	router.Use(middleware.SecurityHeaders)
	router.Use(middleware.CORS(cfg.CORSAllowedOrigins))
	router.Use(middleware.LimitBody(1 << 20))

	router.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	router.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := db.Ping(ctx); err != nil {
			httpx.Error(w, http.StatusServiceUnavailable, "not_ready", "Database is not reachable.")
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"status": "ready"})
	})

	router.Route("/v1", func(r chi.Router) {
		// Unauthenticated auth endpoints (IP rate limited).
		r.Group(func(r chi.Router) {
			r.Use(rateLimiter.Middleware())
			r.Route("/auth", authHandler.PublicRoutes)
		})
		// Provider callbacks authenticate with signatures, not bearer tokens.
		r.Group(func(r chi.Router) {
			r.Use(rateLimiter.Middleware())
			r.Route("/webhooks", func(r chi.Router) {
				webhookHandler.Routes(r)
				if monnifyAdapter != nil {
					monnifyWebhookHandler.Routes(r)
				}
				kycHandler.WebhookRoutes(r)
			})
		})
		// Authenticated API (user rate limited, audited).
		r.Group(func(r chi.Router) {
			r.Use(middleware.Authenticate(authSvc))
			r.Use(rateLimiter.Middleware())
			r.Use(audit.Middleware(db, log))
			r.Route("/users", userHandler.Routes)
			r.Route("/wallets", walletHandler.Routes)
			beneficiaryHandler.Routes(r)
			r.Route("/kyc", kycHandler.Routes)
			splitHandler.Routes(r)
			payoutHandler.Routes(r)
			salaryIDHandler.Routes(r)
			schedulerHandler.Routes(r)
			paymentHandler.Routes(r)
			r.Group(func(r chi.Router) {
				r.Use(middleware.RequireRole("admin"))
				ledgerHandler.AdminRoutes(r)
				workerAdmin.Routes(r)
				webhookHandler.AdminRoutes(r)
				payoutAdmin.Routes(r)
				paymentAdmin.Routes(r)
				routingAdmin.Routes(r)
				r.Get("/admin/health", healthHandler)
				salaryIDHandler.AdminRoutes(r)
				opsAdmin.Routes(r)
			})
		})
	})
	router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		httpx.Error(w, http.StatusNotFound, "not_found", "Resource not found.")
	})
	router.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		httpx.Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
	})

	return &App{
		Config: cfg, Log: log, DB: db, Router: router, Queue: queue, Payout: payoutSvc,
		Scheduler: schedulerSvc, SchedulerRepo: schedulerRepo, Notifications: notificationSvc,
		Webhooks: webhookSvc, MonnifyWebhooks: monnifyWebhookSvc, Wallets: walletSvc, RateLimiter: rateLimiter, Gateway: gatewayRegistry,
		Breakers: resilientPaystack.Breakers(), ProviderHealth: providerHealth, Metrics: metrics,
		RoutingEngine: routingEngine, RoutingRepo: routingRepo, OpsAlerts: opsStore, SalaryID: salaryID,
	}, nil
}

// CheckProviders probes every registered payment provider with a
// documented, non-mutating operation and caches the results. A provider
// outage never stops the application: it only marks provider health as
// degraded/unavailable. Probing the secondary matters for Phase 6 routing:
// an unprobed secondary is health-unknown and therefore ineligible as a
// failover target until a probe succeeds. A successful probe is
// connectivity evidence only, never proof that payouts are operational.
func (a *App) CheckProviders(ctx context.Context) {
	probed := map[string]bool{}
	probe := func(name string) {
		if probed[name] {
			return
		}
		p, err := a.Gateway.Get(name)
		if err != nil {
			return
		}
		hc, ok := p.(gateway.HealthChecker)
		if !ok {
			return
		}
		probed[name] = true
		h := a.ProviderHealth.Check(ctx, p.Name(), hc.CheckHealth)
		a.Log.Info("provider_health_checked", "provider", p.Name(), "status", h.Status,
			"consecutive_failures", h.ConsecutiveFailures, "latency", h.LatencyHuman)
	}
	if p, err := a.Gateway.Default(); err == nil {
		probe(p.Name())
	}
	for _, name := range a.Gateway.Names() {
		probe(name)
	}
}

// Close releases database resources.
func (a *App) Close() { a.DB.Close() }

// routingDescriptorService adapts the descriptor builder to the routing
// admin handler's AdminService interface.
type routingDescriptorService struct {
	describe func(ctx context.Context) ([]routing.Descriptor, error)
}

// Descriptors implements routing.AdminService.
func (s routingDescriptorService) Descriptors(r *http.Request) ([]routing.Descriptor, error) {
	return s.describe(r.Context())
}

type routingDescriptorDeps struct {
	cfg                *config.Config
	registry           *gateway.Registry
	health             *resilience.HealthMonitor
	paystack           *gateway.ResilientProvider
	monnify            *gateway.ResilientProvider
	paystackConfigured bool
	repo               *routing.Repository
	db                 *database.DB
	primary, secondary string
	paystackClient     *paystack.Client
	monnifyClient      *monnify.Client
	balances           *providerBalanceCache
}

// providerBalanceCache caches provider-retrieved balances for the routing
// freshness TTL. Fetch failures fall back to the last cached snapshot
// (whose age the engine then evaluates for staleness) or to unknown.
type providerBalanceCache struct {
	mu      sync.Mutex
	entries map[string]routing.FundingSnapshot
}

func newProviderBalanceCache() *providerBalanceCache {
	return &providerBalanceCache{entries: map[string]routing.FundingSnapshot{}}
}

func (c *providerBalanceCache) get(provider string, ttl time.Duration, fetch func() (routing.FundingSnapshot, bool)) routing.FundingSnapshot {
	if c == nil {
		snap, _ := fetch()
		return snap
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if snap, ok := c.entries[provider]; ok && snap.VerifiedAt != nil && ttl > 0 && time.Since(*snap.VerifiedAt) < ttl {
		return snap
	}
	if snap, ok := fetch(); ok {
		c.entries[provider] = snap
		return snap
	}
	if snap, ok := c.entries[provider]; ok {
		return snap
	}
	return routing.FundingSnapshot{}
}

// buildRoutingDescriptors assembles provider-neutral descriptors from
// configuration, the gateway registry (capabilities), circuit breakers,
// cached health and (best-effort, for display) persisted funding/status.
// The payout service re-reads funding/status transactionally under
// advisory locks before relying on them for money movement.
func buildRoutingDescriptors(ctx context.Context, d routingDescriptorDeps) ([]routing.Descriptor, error) {
	cfg := d.cfg
	names := []string{}
	seen := map[string]bool{}
	for _, n := range append([]string{d.primary, d.secondary}, d.registry.Names()...) {
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		names = append(names, n)
	}
	out := make([]routing.Descriptor, 0, len(names))
	for _, name := range names {
		registered := seen[name]
		if _, err := d.registry.Get(name); err != nil {
			registered = false
		}
		var caps gateway.Capabilities
		if c, err := d.registry.CapabilitiesOf(name); err == nil {
			caps = c
		}
		desc := routing.Descriptor{
			Name: name, Registered: registered, Capabilities: caps,
			Health: string(d.health.Get(name).Status), BreakerState: routing.BreakerClosed,
			Currencies: []string{"NGN"},
			// BankSupportKnown intentionally stays false: eligibility uses
			// per-beneficiary verified bank information instead (Paystack
			// recipient registration proof or a verified
			// beneficiary_provider_mappings row recorded by the F2 workflow
			// through each provider's own list+resolution). A static
			// provider bank set is never invented here.
		}
		if desc.Health == "" {
			desc.Health = routing.HealthUnknown
		}
		switch name {
		case paystack.ProviderName:
			desc.Configured = d.paystackConfigured
			desc.Enabled = d.paystackConfigured
			desc.TransferEnabled = cfg.RoutingPaystackTransferEnabled || !cfg.RoutingAutoFailoverEnabled
			if cfg.RoutingAutoFailoverEnabled {
				desc.TransferEnabled = cfg.RoutingPaystackTransferEnabled
			}
			desc.Verified = cfg.RoutingPaystackVerified
			desc.IsSandbox = !strings.HasPrefix(cfg.PaystackSecretKey, "sk_live_")
			desc.BeneficiaryMode = routing.ModeRecipientCode
			desc.Funding.MinBufferKobo = firstPositive(cfg.RoutingPaystackMinBufferKobo, cfg.RoutingMinFundingBufferKobo)
			desc.Funding.FeeKobo = cfg.RoutingPaystackFeeKobo
			if d.paystack != nil {
				desc.BreakerState = string(d.paystack.BreakerState(gateway.OpTransferInitiation))
			}
			// Paystack transfer initiation is API-key authorized; no
			// unattended-authorization (MFA) gate is modeled for it.
			desc.AuthorizationSatisfied = true
			desc.Priority = 0
		case monnify.ProviderName:
			desc.Configured = cfg.MonnifyEnabled
			desc.Enabled = cfg.MonnifyEnabled
			desc.TransferEnabled = cfg.RoutingMonnifyTransferEnabled
			desc.Verified = cfg.RoutingMonnifyVerified
			desc.IsSandbox = strings.Contains(cfg.MonnifyBaseURL, "sandbox")
			desc.BeneficiaryMode = routing.ModeExplicitDestination
			desc.Funding.MinBufferKobo = firstPositive(cfg.RoutingMonnifyMinBufferKobo, cfg.RoutingMinFundingBufferKobo)
			desc.Funding.FeeKobo = cfg.RoutingMonnifyFeeKobo
			if d.monnify != nil {
				desc.BreakerState = string(d.monnify.BreakerState(gateway.OpTransferInitiation))
			}
			desc.Priority = cfg.RoutingSecondaryPriority
			if desc.Priority == 0 {
				desc.Priority = 100
			}
			// Authorization modeled accurately (F5): Monnify requires
			// account authorization (MFA/OTP by default) and PaySplit never
			// submits OTPs. Satisfied only when MFA is disabled on the
			// account (MONNIFY_MFA_ENABLED=false after Monnify confirms).
			desc.RequiresAuthorization = true
			desc.AuthorizationSatisfied = !cfg.MonnifyMFAEnabled
		default:
			desc.Enabled = true
			desc.TransferEnabled = true
			desc.BeneficiaryMode = routing.ModeEither
			desc.AuthorizationSatisfied = true
			desc.Priority = cfg.RoutingSecondaryPriority
		}
		if name == d.primary {
			desc.Priority = 0
		}
		// Persisted admin status + funding (best effort for display and
		// for the payout pre-read; payout re-checks under lock).
		if d.db != nil && d.repo != nil {
			if st, err := d.repo.GetProviderStatus(ctx, d.db.Pool, name); err == nil {
				desc.AdminDisabled = st.AdminDisabled
			}
			// F4: Verified is derived ONLY from scoped, unexpired evidence
			// (transfer_initiation capability in this provider's actual
			// environment). Config flags (ROUTING_*_VERIFIED) and the
			// legacy provider_routing_status.verified boolean no longer
			// authorize routing by themselves.
			if valid, verr := d.repo.VerifiedForTransfer(ctx, d.db.Pool, name, desc.IsSandbox, time.Now()); verr == nil {
				desc.Verified = valid
			} else {
				desc.Verified = false
			}
			if snap, ok, err := d.repo.LatestFunding(ctx, d.db.Pool, name, "NGN"); err == nil && ok {
				fee := desc.Funding.FeeKobo
				minBuf := desc.Funding.MinBufferKobo
				reserved, _ := d.repo.ReservedTotalSince(ctx, d.db.Pool, name, "NGN", snap.VerifiedAt)
				snap.ReservedKobo = reserved
				if snap.FeeKobo == 0 {
					snap.FeeKobo = fee
				}
				snap.MinBufferKobo = minBuf
				desc.Funding = snap
			}
		}
		// Provider-retrieved balances (documented APIs) override stored
		// snapshots when available: only provider-verified funding can
		// authorize automatic failover.
		desc.Funding = d.providerFunding(ctx, name, desc.Funding)
		out = append(out, desc)
	}
	return out, nil
}

// providerFunding returns the best provider-retrieved balance snapshot
// for a provider (cached for the freshness TTL), preserving fee/buffer
// configuration. On any failure it keeps the stored snapshot untouched.
func (d routingDescriptorDeps) providerFunding(ctx context.Context, name string, current routing.FundingSnapshot) routing.FundingSnapshot {
	timeout := d.cfg.RoutingDecisionTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var snap routing.FundingSnapshot
	var ok bool
	switch name {
	case paystack.ProviderName:
		if d.paystackClient == nil || !d.paystackClient.Enabled() {
			return current
		}
		snap = d.balances.get(name, d.cfg.RoutingFundingFreshness, func() (routing.FundingSnapshot, bool) {
			entries, err := d.paystackClient.FetchBalances(fetchCtx)
			if err != nil {
				return routing.FundingSnapshot{}, false
			}
			for _, e := range entries {
				if strings.EqualFold(e.Currency, "NGN") {
					now := time.Now().UTC()
					return routing.FundingSnapshot{Known: true, ProviderVerified: true,
						AvailableKobo: e.Balance, Currency: "NGN", VerifiedAt: &now}, true
				}
			}
			return routing.FundingSnapshot{}, false
		})
	case monnify.ProviderName:
		if d.monnifyClient == nil || !d.cfg.MonnifyEnabled {
			return current
		}
		snap = d.balances.get(name, d.cfg.RoutingFundingFreshness, func() (routing.FundingSnapshot, bool) {
			wb, err := d.monnifyClient.GetWalletBalance(fetchCtx, d.cfg.MonnifySourceAccount)
			if err != nil || wb == nil {
				return routing.FundingSnapshot{}, false
			}
			now := time.Now().UTC()
			return routing.FundingSnapshot{Known: true, ProviderVerified: true,
				AvailableKobo: wb.AvailableKobo, Currency: wb.Currency, VerifiedAt: &now}, true
		})
	default:
		return current
	}
	_ = ok
	if !snap.Known {
		return current
	}
	snap.FeeKobo = current.FeeKobo
	snap.MinBufferKobo = current.MinBufferKobo
	if d.db != nil && d.repo != nil {
		reserved, _ := d.repo.ReservedTotalSince(ctx, d.db.Pool, name, snap.Currency, snap.VerifiedAt)
		snap.ReservedKobo = reserved
	}
	return snap
}

func firstPositive(values ...int64) int64 {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

func buildSender(cfg *config.Config, log *slog.Logger) notification.Sender {
	switch cfg.EmailProvider {
	case "smtp":
		return notification.SMTPSender{Host: cfg.SMTPHost, Port: cfg.SMTPPort,
			Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.EmailFrom}
	case "resend":
		return notification.ResendSender{APIKey: cfg.ResendAPIKey, From: cfg.EmailFrom}
	case "brevo":
		return notification.BrevoSender{APIKey: cfg.BrevoAPIKey, From: cfg.EmailFrom}
	default:
		return notification.LogSender{Logger: log}
	}
}

// NewRunner builds the worker job runner with all handlers registered.
func (a *App) NewRunner() *worker.Runner {
	runner := worker.NewRunner(a.DB, a.Queue, a.Config.WorkerConcurrency, a.Config.WorkerPollInterval,
		a.Config.WorkerLeaseDuration, a.Config.WorkerHeartbeatInterval, a.Config.WorkerDrainTimeout, a.Log)
	runner.WithJobTimeout(a.Config.WorkerJobTimeout)
	// Phase 10C.2: bounded evidence enrichment + Tier-A classification.
	// Classification only — this job never distributes funds (10C.3 gates
	// distribution on classification). Provider failures return an error
	// for bounded job retry; the deposit stays unconfirmed meanwhile.
	runner.Register(salaryid.JobClassifySalaryDeposit, func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			DepositID string `json:"deposit_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		id, err := parseUUID(p.DepositID)
		if err != nil {
			return err
		}
		var providerName string
		if err := a.DB.Pool.QueryRow(ctx, `SELECT provider FROM salary_deposits WHERE id = $1`, id).Scan(&providerName); err != nil {
			return err
		}
		txnSvc, err := a.Gateway.Transactions(providerName)
		if err != nil {
			return nil // no transaction service for this provider: stays unconfirmed
		}
		rec, err := a.SalaryID.EnrichAndClassify(ctx, id, txnSvc)
		if err != nil {
			return err
		}
		// Conservative reversal detector (decision 6): only exact
		// reversed status on the verified record may debit; fuzzy or
		// unverified evidence becomes an incident, never a debit.
		if rec != nil {
			switch salaryid.EvaluateReversalEvidence(rec.Status, rec.RawStatus, true) {
			case salaryid.ReversalVerified:
				return a.Payout.HandleVerifiedDepositReversal(ctx, id, rec.AmountKobo)
			case salaryid.ReversalUnverifiedIncident:
				a.Payout.ReportUnverifiedReversalEvidence(ctx, id, rec.Reference,
					"verified record shows reversal-like status "+rec.RawStatus+" (not exact reversed); no debit taken")
			}
		}
		return nil
	})
	runner.Register(payout.JobProcessSalaryDeposit, func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			DepositID string `json:"deposit_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		id, err := parseUUID(p.DepositID)
		if err != nil {
			return err
		}
		return a.Payout.ProcessSalaryDeposit(ctx, id)
	})
	runner.Register(payout.JobProcessPayout, func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			PayoutID    string `json:"payout_id"`
			ManualRetry bool   `json:"manual_retry"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		id, err := parseUUID(p.PayoutID)
		if err != nil {
			return err
		}
		if p.ManualRetry {
			return a.Payout.ProcessPayoutExplicitRetry(ctx, id)
		}
		return a.Payout.ProcessPayout(ctx, id)
	})
	runner.Register(webhook.JobProcessWebhook, func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			EventID string `json:"event_id"`
		}
		// payload is produced by webhook.Service.HandlePaystack
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		id, err := parseUUID(p.EventID)
		if err != nil {
			return err
		}
		return a.Webhooks.ProcessEvent(ctx, id)
	})
	if a.MonnifyWebhooks != nil {
		runner.Register(webhook.JobProcessMonnifyWebhook, func(ctx context.Context, payload json.RawMessage) error {
			var p struct {
				EventID string `json:"event_id"`
			}
			if err := json.Unmarshal(payload, &p); err != nil {
				return err
			}
			id, err := parseUUID(p.EventID)
			if err != nil {
				return err
			}
			return a.MonnifyWebhooks.ProcessEvent(ctx, id)
		})
	}
	runner.Register(scheduler.JobRunSchedule, func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			ScheduleID string `json:"schedule_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		id, err := parseUUID(p.ScheduleID)
		if err != nil {
			return err
		}
		s, err := a.SchedulerRepo.GetByID(ctx, a.DB.Pool, id)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return nil
			}
			return err
		}
		if !s.IsActive {
			return nil
		}
		amount := int64(0)
		// Phase 10C.3: amount==0 means "all spendable identified funds"
		// (resolved inside ExecuteScheduled under lock). Unconfirmed
		// funds are never scheduled into a distribution (V2 closed);
		// shortfalls skip-and-notify unless the schedule explicitly
		// prefers partial execution.
		if s.AmountKobo != nil {
			amount = *s.AmountKobo
		}
		if _, err := a.Payout.ExecuteScheduled(ctx, s.UserID, amount, s.AllowPartialDistribution, s.PayrollSourceID); err != nil {
			if errors.Is(err, payout.ErrScheduleInsufficientIdentified) || errors.Is(err, payout.ErrAutoDistributionSuspended) || errors.Is(err, payout.ErrProvenanceDriftSuspended) {
				a.Log.Warn("scheduled split skipped: insufficient identified salary funds", "schedule_id", id)
				var email, first string
				if err := a.DB.Pool.QueryRow(ctx, `SELECT email, first_name FROM users WHERE id = $1`, s.UserID).Scan(&email, &first); err == nil {
					uid := s.UserID
					_ = a.DB.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
						return a.Notifications.EnqueuePayoutResultDeduped(ctx, tx, &user.User{ID: uid, Email: email, FirstName: first},
							amount, "schedule "+id.String(), "skipped",
							"Your scheduled distribution was skipped because confirmed salary funds were insufficient. Unconfirmed funds were not used.",
							"schedule_skip:"+id.String()+":"+time.Now().Format("2006-01-02"))
					})
				}
				return nil
			}
			if errors.Is(err, wallet.ErrInsufficientWalletBalance) {
				a.Log.Warn("scheduled split skipped: insufficient balance", "schedule_id", id)
				return nil
			}
			return err
		}
		return nil
	})
	return runner
}

func parseUUID(s string) (uuid.UUID, error) {
	if s == "" {
		return uuid.Nil, errors.New("missing id")
	}
	return uuid.Parse(s)
}
