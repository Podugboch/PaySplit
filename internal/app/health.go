package app

import (
	"context"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/opsalerts"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/migrations"
)

// AdminHealth returns the admin-only operational health view (Phase 7):
// database + pool + migration version, queue depths, provider health and
// breaker states, unresolved intents, webhook backlog, reconciliation
// recency, open discrepancies, funding freshness and open alerts.
// It contains counts and ages only — no account, identity or payload data.
// Mounted behind admin authentication in app.New.
func (a *App) AdminHealth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := map[string]any{}

	// Database + pool + migration version.
	dbSection := map[string]any{"ok": false}
	if err := a.DB.Ping(ctx); err == nil {
		dbSection["ok"] = true
		stat := a.DB.Pool.Stat()
		dbSection["pool"] = map[string]any{
			"total_conns": stat.TotalConns(), "acquired": stat.AcquiredConns(),
			"idle": stat.IdleConns(), "max_conns": stat.MaxConns(),
			"empty_acquire_count": stat.EmptyAcquireCount(),
		}
		if v, verr := database.MigrationVersion(ctx, a.Config.DatabaseURL, migrations.FS); verr == nil {
			dbSection["migration_version"] = v
		}
	}
	out["database"] = dbSection

	// Queue depths + oldest pending.
	queue := map[string]any{}
	rows, err := a.DB.Pool.Query(ctx, `SELECT status, COUNT(*) FROM jobs GROUP BY status`)
	if err == nil {
		byStatus := map[string]int64{}
		for rows.Next() {
			var st string
			var n int64
			_ = rows.Scan(&st, &n)
			byStatus[st] = n
		}
		rows.Close()
		queue["by_status"] = byStatus
		var oldestAge *float64
		_ = a.DB.Pool.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM now() - MIN(created_at)) FROM jobs WHERE status='queued'`).Scan(&oldestAge)
		if oldestAge != nil {
			queue["oldest_pending_age_seconds"] = *oldestAge
		}
	}
	out["queue"] = queue

	// Providers: health + breaker snapshots for key operations.
	var providers []map[string]any
	for _, name := range a.Gateway.Names() {
		entry := map[string]any{"name": name, "health": string(a.ProviderHealth.Get(name).Status)}
		if p, perr := a.Gateway.Get(name); perr == nil {
			if br, ok := p.(*gateway.ResilientProvider); ok {
				ops := map[string]any{}
				for _, op := range []string{gateway.OpTransferInitiation, gateway.OpVirtualAccounts} {
					ops[op] = br.BreakerStatus(op)
				}
				entry["breakers"] = ops
			}
		}
		providers = append(providers, entry)
	}
	out["providers"] = providers

	// Unresolved payment intents by state.
	intents := map[string]int64{}
	if irows, ierr := a.DB.Pool.Query(ctx, `SELECT state, COUNT(*) FROM payment_intents GROUP BY state`); ierr == nil {
		for irows.Next() {
			var st string
			var n int64
			_ = irows.Scan(&st, &n)
			intents[st] = n
		}
		irows.Close()
	}
	out["intents_by_state"] = intents

	// Webhook backlog.
	var whPending, whFailedHour int64
	_ = a.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM webhook_events WHERE status <> 'processed'`).Scan(&whPending)
	_ = a.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM webhook_events WHERE status='failed' AND updated_at > now() - interval '1 hour'`).Scan(&whFailedHour)
	out["webhooks"] = map[string]any{"pending": whPending, "failed_last_hour": whFailedHour}

	// Latest reconciliation run per kind.
	type runInfo struct {
		Kind       string     `json:"kind"`
		Status     string     `json:"status"`
		FinishedAt *time.Time `json:"finished_at,omitempty"`
	}
	var runs []runInfo
	if rrows, rerr := a.DB.Pool.Query(ctx, `SELECT DISTINCT ON (kind) kind, status, finished_at FROM reconciliation_runs ORDER BY kind, started_at DESC`); rerr == nil {
		for rrows.Next() {
			var ri runInfo
			_ = rrows.Scan(&ri.Kind, &ri.Status, &ri.FinishedAt)
			runs = append(runs, ri)
		}
		rrows.Close()
	}
	out["reconciliation_latest"] = runs

	// Open financial discrepancies.
	var discOpen, discCrit int64
	_ = a.DB.Pool.QueryRow(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE severity='critical') FROM financial_discrepancies WHERE status='open'`).Scan(&discOpen, &discCrit)
	out["discrepancies"] = map[string]any{"open_total": discOpen, "open_critical": discCrit}

	// Provider funding freshness (ages only).
	funding := map[string]any{}
	for _, provider := range []string{"paystack", "monnify"} {
		entry := map[string]any{}
		if snap, ok, ferr := a.RoutingRepo.LatestFunding(ctx, a.DB.Pool, provider, "NGN"); ferr == nil && ok {
			entry["provider_verified"] = snap.ProviderVerified
			entry["known"] = snap.Known
			if snap.VerifiedAt != nil {
				age := time.Since(*snap.VerifiedAt).Seconds()
				entry["age_seconds"] = age
				entry["stale"] = age > a.Config.RoutingFundingFreshness.Seconds() && snap.Known
			}
		} else {
			entry["known"] = false
		}
		funding[provider] = entry
	}
	out["funding"] = funding

	// Salary identification & provenance (Phase 10C.5): counts and totals
	// only — no sender evidence, fingerprints, or account data.
	if a.SalaryID != nil {
		// Phase 10D.1: report the effective suspension (config OR the
		// durable DB control row). An unreadable control row is reported
		// as suspended because that is the fail-closed runtime behaviour.
		suspended := a.Config.AutoDistributionSuspended
		if v, serr := a.SalaryID.AutoDistributionSuspended(ctx, a.DB.Pool); serr == nil {
			suspended = suspended || v
		} else {
			suspended = true
		}
		sal := map[string]any{
			"auto_distribution_suspended": suspended,
			"sender_key_configured":       a.SalaryID.SenderKeyConfigured(),
		}
		byClass := map[string]int64{}
		if crows, cerr := a.DB.Pool.Query(ctx, `SELECT classification_status, COUNT(*) FROM salary_deposits GROUP BY classification_status`); cerr == nil {
			for crows.Next() {
				var st string
				var n int64
				_ = crows.Scan(&st, &n)
				byClass[st] = n
			}
			crows.Close()
		}
		sal["deposits_by_classification"] = byClass
		var totI, totU, totD int64
		_ = a.DB.Pool.QueryRow(ctx, `SELECT COALESCE(SUM(identified_unconsumed_kobo),0),
			COALESCE(SUM(unconfirmed_unconsumed_kobo),0), COALESCE(SUM(deficit_kobo),0)
			FROM user_provenance_balances`).Scan(&totI, &totU, &totD)
		sal["provenance_totals"] = map[string]any{
			"identified_unconsumed_kobo":  totI,
			"unconfirmed_unconsumed_kobo": totU,
			"deficit_kobo":                totD,
		}
		drift := 0
		if report, rerr := a.SalaryID.ActivationReport(ctx, a.DB.Pool); rerr == nil {
			for _, u := range report {
				if u.HasDrift {
					drift++
				}
			}
		}
		sal["drift_users"] = drift
		out["salary_identification"] = sal
	}

	// Open operational alerts.
	if a.OpsAlerts != nil {
		if total, critical, aerr := a.OpsAlerts.OpenCounts(ctx); aerr == nil {
			out["alerts"] = map[string]any{"open_total": total, "open_critical": critical}
		}
	}

	out["generated_at"] = time.Now().UTC().Format(time.RFC3339)
	httpx.JSON(w, http.StatusOK, map[string]any{"data": out})
}

// OpsSnapshot builds the evaluator snapshot for the ops-alerts ticker
// (worker maintenance loop). Exported for cmd/worker use.
func (a *App) OpsSnapshot(ctx context.Context) opsalerts.Snapshot {
	snap := opsalerts.Snapshot{
		ProviderHealth:          map[string]string{},
		FundingAgeSeconds:       map[string]*float64{},
		SecondaryFundingChecked: a.Config.RoutingAutoFailoverEnabled,
	}
	snap.DBOK = a.DB.Ping(ctx) == nil
	if a.SalaryID != nil {
		if report, rerr := a.SalaryID.ActivationReport(ctx, a.DB.Pool); rerr == nil {
			for _, u := range report {
				if u.HasDrift {
					snap.ProvenanceDriftUsers++
				}
			}
		}
	}
	for _, name := range a.Gateway.Names() {
		snap.ProviderHealth[name] = string(a.ProviderHealth.Get(name).Status)
	}
	for _, provider := range []string{"paystack", "monnify"} {
		snap.FundingAgeSeconds[provider] = nil
		if fs, ok, ferr := a.RoutingRepo.LatestFunding(ctx, a.DB.Pool, provider, "NGN"); ferr == nil && ok && fs.VerifiedAt != nil {
			age := time.Since(*fs.VerifiedAt).Seconds()
			snap.FundingAgeSeconds[provider] = &age
		}
	}
	return snap
}
