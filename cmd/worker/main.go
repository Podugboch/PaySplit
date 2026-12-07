// Command worker runs PaySplit background jobs, schedules, reconciliation and
// notification delivery.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/logging"
)

func main() {
	if err := run(); err != nil {
		slog.Error("worker exited with error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logging.New(cfg.Env, os.Getenv("LOG_LEVEL"))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := app.New(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer a.Close()

	// Scheduler loop: claim due pay cycles.
	go func() {
		ticker := time.NewTicker(cfg.SchedulerInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := a.Scheduler.RunDue(ctx, 50); err != nil {
					log.Error("scheduler_run_failed", "error", err)
				}
			}
		}
	}()

	// Maintenance loop: leases, webhooks, notifications, reconciliation.
	go func() {
		notifyTicker := time.NewTicker(30 * time.Second)
		reconcileTicker := time.NewTicker(cfg.ReconciliationInterval)
		leaseTicker := time.NewTicker(30 * time.Second)
		webhookTicker := time.NewTicker(time.Minute)
		depositTicker := time.NewTicker(cfg.DepositReconcileInterval)
		healthTicker := time.NewTicker(cfg.ProviderHealthInterval)
		alertTicker := time.NewTicker(time.Minute)
		defer alertTicker.Stop()
		defer notifyTicker.Stop()
		defer reconcileTicker.Stop()
		defer leaseTicker.Stop()
		defer webhookTicker.Stop()
		defer depositTicker.Stop()
		defer healthTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-notifyTicker.C:
				if _, err := a.Notifications.DeliverPending(ctx, 50, cfg.JobMaxAttempts); err != nil {
					log.Error("notification_delivery_failed", "error", err)
				}
			case <-reconcileTicker.C:
				if _, err := a.Payout.ReconcilePayouts(ctx, 50); err != nil {
					log.Warn("payout_reconciliation_failed", "error", err)
				}
			case <-leaseTicker.C:
				if n, err := a.Queue.ReclaimStale(ctx, a.DB, 50); err != nil {
					log.Error("stale_job_reclaim_failed", "error", err)
				} else if n > 0 {
					log.Warn("stale_jobs_reclaimed", "count", n)
				}
			case <-webhookTicker.C:
				if n, err := a.Webhooks.RequeueStale(ctx, time.Now().Add(-10*time.Minute), 50); err != nil {
					log.Error("webhook_requeue_failed", "error", err)
				} else if n > 0 {
					log.Warn("stale_webhooks_requeued", "count", n)
				}
			case <-healthTicker.C:
				a.CheckProviders(ctx)
			case <-alertTicker.C:
				if _, err := a.OpsAlerts.Evaluate(ctx, a.OpsSnapshot(ctx)); err != nil {
					log.Error("ops_alert_evaluation_failed", "error", err)
				}
			case <-depositTicker.C:
				if checked, reversed, err := a.Payout.VerifyDepositReversals(ctx, 50); err != nil {
					log.Warn("deposit_reversal_verification_failed", "error", err)
				} else if reversed > 0 {
					log.Warn("deposit_reversals_applied", "checked", checked, "reversed", reversed)
				}
				if n, err := a.Payout.ReconcileDeposits(ctx, 100); err != nil {
					log.Error("deposit_reconciliation_failed", "error", err)
				} else if n > 0 {
					log.Info("missed_deposits_reconciled", "count", n)
				}
			}
		}
	}()

	runner := a.NewRunner()
	log.Info("worker_started", "concurrency", cfg.WorkerConcurrency)
	runner.Run(ctx)
	log.Info("worker_stopped")
	return nil
}
