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

	// Maintenance loop: notification outbox and provider reconciliation.
	go func() {
		notifyTicker := time.NewTicker(30 * time.Second)
		reconcileTicker := time.NewTicker(cfg.ReconciliationInterval)
		defer notifyTicker.Stop()
		defer reconcileTicker.Stop()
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
			}
		}
	}()

	runner := a.NewRunner()
	log.Info("worker_started", "concurrency", cfg.WorkerConcurrency)
	runner.Run(ctx)
	log.Info("worker_stopped")
	return nil
}
