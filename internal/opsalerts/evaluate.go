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
	// Phase 20 recovery monitoring (nil = not configured/unknown).
	BackupConfigured    bool
	BackupAgeSeconds    *float64 // authenticated age of newest VALID backup manifest; nil if none valid
	BackupStale         bool     // producer-side: age exceeds configured BACKUP_MAX_AGE
	BackupInvalid       bool     // newest backup failed manifest/artifact verification
	AnchorConfigured    bool
	AnchorLagSeconds    *float64 // now - latest checkpoint timestamp; nil with configured=true means none/invalid
	AnchorLagStale      bool     // producer-side: lag exceeds configured AUDIT_ANCHOR_MAX_LAG
	AnchorInvalid       bool     // checkpoint chain/signature verification failed
	RecoveryQuarantined bool
}

func backupStaleMsg(snap Snapshot) string {
	if snap.BackupAgeSeconds == nil {
		return "no backup manifest found in BACKUP_DIR"
	}
	return fmt.Sprintf("newest backup manifest age %.0fs exceeds configured BACKUP_MAX_AGE", *snap.BackupAgeSeconds)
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

	// Phase 17: conflicting webhook evidence + signature-rejection spikes.
	var whConflict int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM financial_discrepancies
		WHERE status='open' AND kind IN ('webhook_payload_mismatch','transfer_amount_mismatch')`).Scan(&whConflict); err != nil {
		return nil, err
	}
	add("webhook_conflicts", "critical", "webhook_events", whConflict > 0, "%d open webhook conflict discrepancies", whConflict)

	var sigReject int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE action='webhook.signature_rejected' AND occurred_at > now() - interval '1 hour'`).Scan(&sigReject); err != nil {
		return nil, err
	}
	add("webhook_signature_rejections", "warning", "webhooks", sigReject >= 10, "%d webhook signature rejections in the last hour", sigReject)

	// Phase 18: integrity-monitor drift + stale-worker fencing refusals.
	var drift int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM financial_discrepancies
		WHERE status='open' AND kind IN ('ledger_account_drift','wallet_ledger_drift','ledger_unbalanced','provenance_drift','audit_chain_broken','reservation_without_posting','reservation_amount_mismatch','orphan_reversal','attempt_inconsistency')`).Scan(&drift); err != nil {
		return nil, err
	}
	add("financial_integrity_drift", "critical", "integrity_monitor", drift > 0, "%d open financial integrity drift discrepancies", drift)

	var leaseLost int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE action='worker.lease_lost' AND occurred_at > now() - interval '1 hour'`).Scan(&leaseLost); err != nil {
		return nil, err
	}
	add("worker_lease_losses", "warning", "workers", leaseLost >= 10, "%d worker lease losses in the last hour", leaseLost)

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

	// Phase 20: backup freshness, audit anchor lag/validity, quarantine.
	if snap.BackupConfigured {
		// Threshold comparison lives in the config-aware snapshot producer.
		// Freshness is authenticated (verified manifest created_at), never
		// file mtime: an invalid newest backup is its own critical alert.
		add("backup_invalid", "critical", "backups", snap.BackupInvalid,
			"newest backup failed signed-manifest/artifact verification")
		add("backup_stale", "critical", "backups", snap.BackupAgeSeconds == nil || snap.BackupStale, "%s", backupStaleMsg(snap))
	}
	if snap.AnchorConfigured {
		add("audit_anchor_invalid", "critical", "audit_anchor", snap.AnchorInvalid,
			"audit anchor verification failed (signature, linkage, environment, or DB-head mismatch)")
		lagBad := !snap.AnchorInvalid && (snap.AnchorLagSeconds == nil || snap.AnchorLagStale)
		add("audit_anchor_lag", "critical", "audit_anchor", lagBad,
			"audit anchor stale or missing beyond configured maximum lag")
	}
	add("recovery_quarantine", "warning", "recovery_state", snap.RecoveryQuarantined,
		"database is in recovery quarantine: financial execution suspended pending verified clearance")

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
