package opsalerts

import (
	"context"
	"fmt"
	"time"
)

// Snapshot carries externally-observed operational state into Evaluate.
// DB-backed conditions are queried by the evaluator itself.
type Snapshot struct {
	DBOK                    bool
	ProviderHealth          map[string]string   // provider -> healthy|degraded|unavailable|unknown
	FundingAgeSeconds       map[string]*float64 // provider -> snapshot age (nil = unknown)
	SecondaryFundingChecked bool                // only alert on funding when checked (routing enabled)
	ProvenanceDriftUsers    int                 // users with provenance reconciliation drift (Phase 10C.5)
}

type condition struct {
	kind, severity, entity, message string
	active                          bool
}

const (
	queueBacklogThreshold    = 1000
	stuckIntentAge           = 15 * time.Minute
	webhookFailuresPerHour   = 10
	fundingStaleAfterSeconds = 1200 // 2x the default 10m freshness TTL
)

// Evaluate derives alerts from current operational conditions: active
// conditions upsert alerts (deduplicated), cleared conditions auto-resolve
// their alert. Returns the number of NEW alerts fired.
func (s *Store) Evaluate(ctx context.Context, snap Snapshot) (int, error) {
	conds, err := s.conditions(ctx, snap)
	if err != nil {
		return 0, err
	}
	fired := 0
	for _, c := range conds {
		if c.active {
			inserted, rerr := s.Record(ctx, c.kind, c.severity, c.entity, c.message)
			if rerr != nil {
				return fired, rerr
			}
			if inserted {
				fired++
			}
		} else {
			if rerr := s.ResolveByKindEntity(ctx, c.kind, c.entity, "system:evaluator"); rerr != nil {
				return fired, rerr
			}
		}
	}
	return fired, nil
}

func (s *Store) conditions(ctx context.Context, snap Snapshot) ([]condition, error) {
	var out []condition
	add := func(kind, severity, entity string, active bool, format string, args ...any) {
		out = append(out, condition{kind: kind, severity: severity, entity: entity, active: active, message: fmt.Sprintf(format, args...)})
	}

	// Database connectivity (snapshot supplied by the caller ping).
	add("db_down", "critical", "database", !snap.DBOK,
		"database ping failed")

	// Provider health.
	for provider, health := range snap.ProviderHealth {
		switch health {
		case "unavailable":
			add("provider_unavailable", "critical", "provider:"+provider, true, "provider %s health is unavailable", provider)
		case "degraded":
			add("provider_degraded", "warning", "provider:"+provider, true, "provider %s health is degraded", provider)
		default:
			add("provider_unavailable", "critical", "provider:"+provider, false, "")
			add("provider_degraded", "warning", "provider:"+provider, false, "")
		}
	}

	// Stuck payment intents (unknown/submitted/processing older than 15m).
	var stuck int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM payment_intents
		WHERE state IN ('unknown','submitted') AND updated_at < now() - interval '15 minutes'`).Scan(&stuck); err != nil {
		return nil, err
	}
	add("stuck_intents", "critical", "payment_intents", stuck > 0, "%d payment intents stuck in unknown/submitted >15m", stuck)

	// Critical open discrepancies.
	var critDisc int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM financial_discrepancies
		WHERE status='open' AND severity='critical'`).Scan(&critDisc); err != nil {
		return nil, err
	}
	add("critical_discrepancies", "critical", "financial_discrepancies", critDisc > 0, "%d open critical financial discrepancies", critDisc)

	// Queue backlog.
	var backlog int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')`).Scan(&backlog); err != nil {
		return nil, err
	}
	// Provenance drift (activation reconciliation, Phase 10C.5).
	add("provenance_drift", "critical", "salary_provenance", snap.ProvenanceDriftUsers > 0,
		"%d users with provenance drift (activation reconciliation)", snap.ProvenanceDriftUsers)

	add("queue_backlog", "warning", "jobs", backlog > queueBacklogThreshold, "%d jobs queued/running exceeds threshold %d", backlog, queueBacklogThreshold)

	// Dead-letter jobs present.
	var dead int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE status='dead'`).Scan(&dead); err != nil {
		return nil, err
	}
	add("dead_letter_jobs", "warning", "jobs", dead > 0, "%d dead-letter jobs require review/replay", dead)

	// Repeated webhook failures in the last hour.
	var whFail int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM webhook_events
		WHERE status='failed' AND updated_at > now() - interval '1 hour'`).Scan(&whFail); err != nil {
		return nil, err
	}
	add("webhook_failures", "warning", "webhooks", whFail > webhookFailuresPerHour, "%d webhook failures in the last hour", whFail)

	// Latest reconciliation run per kind failed.
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (kind) kind, status FROM reconciliation_runs ORDER BY kind, started_at DESC`)
	if err != nil {
		return nil, err
	}
	latest := map[string]string{}
	for rows.Next() {
		var kind, status string
		if err := rows.Scan(&kind, &status); err != nil {
			rows.Close()
			return nil, err
		}
		latest[kind] = status
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, kind := range []string{"payouts", "deposits"} {
		failed := latest[kind] == "failed"
		add("reconciliation_failure", "critical", "reconciliation:"+kind, failed, "latest %s reconciliation run failed", kind)
	}

	// Provider funding freshness (only when the caller checks it, i.e.
	// routing/failover is enabled — unknown funding otherwise is normal).
	if snap.SecondaryFundingChecked {
		for provider, age := range snap.FundingAgeSeconds {
			stale := age == nil || *age > fundingStaleAfterSeconds
			desc := "unknown"
			if age != nil {
				desc = fmt.Sprintf("%.0fs old", *age)
			}
			add("funding_stale", "warning", "provider:"+provider, stale, "provider %s funding snapshot %s", provider, desc)
		}
	}
	return out, nil
}
