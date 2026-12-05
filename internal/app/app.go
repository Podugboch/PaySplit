// Package app is the composition root shared by the API and worker binaries.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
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
	"github.com/Podugboch/PaySplit/internal/payment"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/scheduler"
	"github.com/Podugboch/PaySplit/internal/split"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/Podugboch/PaySplit/internal/wallet"
	"github.com/Podugboch/PaySplit/internal/webhook"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/Podugboch/PaySplit/migrations"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// App holds every wired service and the HTTP router.
type App struct {
	Config        *config.Config
	Log           *slog.Logger
	DB            *database.DB
	Router        http.Handler
	Queue         *worker.Queue
	Payout        *payout.Service
	Scheduler     *scheduler.Service
	SchedulerRepo *scheduler.Repository
	Notifications *notification.Service
	Wallets       *wallet.Service
	RateLimiter   *middleware.RateLimiter
}

// New opens the database, migrates it, wires services and builds the router.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger) (*App, error) {
	db, err := database.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns)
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

	// Providers.
	paystackClient := paystack.NewClient(cfg.PaystackBaseURL, cfg.PaystackSecretKey, nil)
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
	kycSvc := kyc.NewService(db, kycRepo, userRepo, bytidClient, notificationSvc, log, kycLimits, cfg.BytidWebhookSecret)

	beneficiarySvc := beneficiary.NewService(db, beneficiaryRepo, paystackClient)

	ruleSvc := split.NewRuleService(db, splitRuleRepo, beneficiaryRepo)
	execSvc := split.NewExecutionService(db, splitRuleRepo, splitExecRepo, walletSvc)

	queue := worker.NewQueue()
	var transferProvider payout.Provider
	if paystackClient.Enabled() {
		transferProvider = paystackClient
	}
	payoutSvc := payout.NewService(payout.Deps{
		DB: db, Repo: payoutRepo, Users: userRepo, Beneficiaries: beneficiaryRepo,
		Wallets: walletSvc, Ledger: ledgerSvc, SplitExec: execSvc, SplitRepo: splitExecRepo,
		Notifications: notificationSvc, Provider: transferProvider, Queue: queue,
		Limits: kycLimits, Log: log,
	})

	webhookSvc := webhook.NewService(db, webhookRepo, payoutSvc, userRepo, cfg.PaystackWebhookSecret, log)
	schedulerSvc := scheduler.NewService(db, schedulerRepo, queue, log)
	paymentSvc := payment.NewService(db, paystackClient, cfg.PaystackPreferredBank, log)

	// HTTP handlers.
	authHandler := auth.NewHandler(authSvc)
	userHandler := user.NewHandler(db.Pool, userRepo)
	walletHandler := wallet.NewHandler(walletSvc)
	beneficiaryHandler := beneficiary.NewHandler(beneficiarySvc)
	kycHandler := kyc.NewHandler(kycSvc)
	schedulerHandler := scheduler.NewHandler(schedulerSvc)
	webhookHandler := webhook.NewHandler(webhookSvc)
	ledgerHandler := ledger.NewHandler(db, ledgerSvc)
	idem := middleware.NewIdempotency(db)
	splitHandler := split.NewHandler(ruleSvc, execSvc, payoutSvc, idem)
	payoutHandler := payout.NewHandler(payoutSvc, idem)
	paymentHandler := payment.NewHandler(paymentSvc, userRepo, idem)

	rateLimiter := middleware.NewRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst)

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
			schedulerHandler.Routes(r)
			paymentHandler.Routes(r)
			r.Group(func(r chi.Router) {
				r.Use(middleware.RequireRole("admin"))
				ledgerHandler.AdminRoutes(r)
			})
		})
	})
	router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		httpx.Error(w, http.StatusNotFound, "not_found", "Resource not found.")
	})
	router.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		httpx.Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
	})

	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rateLimiter.Sweep(30 * time.Minute)
			}
		}
	}()

	return &App{
		Config: cfg, Log: log, DB: db, Router: router, Queue: queue, Payout: payoutSvc,
		Scheduler: schedulerSvc, SchedulerRepo: schedulerRepo, Notifications: notificationSvc,
		Wallets: walletSvc, RateLimiter: rateLimiter,
	}, nil
}

// Close releases database resources.
func (a *App) Close() { a.DB.Close() }

func buildSender(cfg *config.Config, log *slog.Logger) notification.Sender {
	switch cfg.EmailProvider {
	case "smtp":
		return notification.SMTPSender{Host: cfg.SMTPHost, Port: cfg.SMTPPort,
			Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.EmailFrom}
	case "resend":
		return notification.ResendSender{APIKey: cfg.ResendAPIKey, From: cfg.EmailFrom}
	default:
		return notification.LogSender{Logger: log}
	}
}

// NewRunner builds the worker job runner with all handlers registered.
func (a *App) NewRunner() *worker.Runner {
	runner := worker.NewRunner(a.DB, a.Queue, a.Config.WorkerConcurrency, a.Config.WorkerPollInterval, a.Log)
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
			PayoutID string `json:"payout_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		id, err := parseUUID(p.PayoutID)
		if err != nil {
			return err
		}
		return a.Payout.ProcessPayout(ctx, id)
	})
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
		if s.AmountKobo != nil {
			amount = *s.AmountKobo
		} else {
			w, err := a.Wallets.GetByType(ctx, a.DB.Pool, s.UserID, wallet.TypeCollection)
			if err != nil {
				return err
			}
			amount = w.AvailableBalance
		}
		if amount <= 0 {
			return nil
		}
		if _, err := a.Payout.ExecuteScheduled(ctx, s.UserID, amount); err != nil {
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
