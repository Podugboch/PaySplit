// Package integritymonitor runs bounded, read-only financial
// invariant verification (Phase 18). It detects drift, records run
// evidence, creates deduplicated discrepancies and — in enforce
// mode only — sets the existing durable distribution suspension.
// It never repairs balances or moves money.
package integritymonitor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// JobType is the durable worker job for a monitor run.
const JobType = "integrity_monitor"

// Modes (synthetic/operator configuration; mandatory transactional
// invariants in the database are enforced regardless of mode).
const (
	ModeObserve = "observe"
	ModeEnforce = "enforce"
)

const maxFindingsPerCheck = 100

type Service struct {
	db       *database.DB
	salaryID *salaryid.Service
	mode     string
	log      *slog.Logger
}

func NewService(db *database.DB, salaryID *salaryid.Service, mode string, log *slog.Logger) *Service {
	if mode != ModeEnforce {
		mode = ModeObserve
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{db: db, salaryID: salaryID, mode: mode, log: log}
}

// Mode returns the configured monitor mode.
func (s *Service) Mode() string { return s.mode }

type finding struct {
	Kind     string
	Entity   string
	EntityID string
	Ref      string
	Severity string
	Detail   string
}

// Result summarizes one monitor run.
type Result struct {
	RunID         uuid.UUID
	Mode          string
	DriftCount    int
	CriticalCount int
	Checks        map[string]int
	Suspended     bool
}

// RunOnce executes one bounded invariant verification pass over a
// consistent read-only snapshot, then durably records the run and
// any discrepancies (and, in enforce mode, protective suspension).
func (s *Service) RunOnce(ctx context.Context) (*Result, error) {
	started := time.Now()
	var findings []finding
	checks := map[string]int{}
	var snapshotCounts map[string]int

	// Consistent snapshot for all read checks.
	tx, err := s.db.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, database.MapError(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // read-only snapshot

	add := func(check string, f finding) {
		checks[check]++
		if len(findings) < maxFindingsPerCheck*8 {
			findings = append(findings, f)
		}
	}

	// 1. Ledger account projection vs signed entry sum.
	rows, err := tx.Query(ctx, `SELECT a.id FROM ledger_accounts a
		WHERE a.balance <> COALESCE((SELECT SUM(CASE WHEN e.direction = a.normal_side THEN e.amount_kobo ELSE -e.amount_kobo END)
			FROM ledger_entries e WHERE e.account_id = a.id), 0)
		ORDER BY a.id LIMIT $1`, maxFindingsPerCheck)
	if err != nil {
		return nil, database.MapError(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		add("ledger_account_drift", finding{Kind: "ledger_account_drift", Entity: "ledger_account", EntityID: id.String(), Ref: id.String(), Severity: "critical", Detail: "ledger account balance does not equal signed sum of entries"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}

	// 2. Wallet projection vs its ledger wallet account.
	rows, err = tx.Query(ctx, `SELECT w.id FROM wallets w
		JOIN ledger_accounts la ON la.wallet_id = w.id
		WHERE w.available_balance + w.reserved_balance <> la.balance
		ORDER BY w.id LIMIT $1`, maxFindingsPerCheck)
	if err != nil {
		return nil, database.MapError(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		add("wallet_ledger_drift", finding{Kind: "wallet_ledger_drift", Entity: "wallet", EntityID: id.String(), Ref: id.String(), Severity: "critical", Detail: "wallet projection does not equal ledger wallet account balance"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}

	// 3. Unbalanced ledger transactions (defence in depth; deferred
	// triggers and posting profiles should make this unreachable).
	rows, err = tx.Query(ctx, `SELECT t.id FROM ledger_transactions t
		WHERE COALESCE((SELECT SUM(amount_kobo) FILTER (WHERE direction='debit') FROM ledger_entries e WHERE e.transaction_id=t.id),0)
		   <> COALESCE((SELECT SUM(amount_kobo) FILTER (WHERE direction='credit') FROM ledger_entries e WHERE e.transaction_id=t.id),0)
		ORDER BY t.id LIMIT $1`, maxFindingsPerCheck)
	if err != nil {
		return nil, database.MapError(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		add("ledger_unbalanced", finding{Kind: "ledger_unbalanced", Entity: "ledger_transaction", EntityID: id.String(), Ref: id.String(), Severity: "critical", Detail: "ledger transaction debits do not equal credits"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}

	// 4. Reversal linkage: *.reversal postings without an original.
	var orphanReversals int64
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM ledger_transactions
		WHERE kind LIKE '%.reversal' AND reverses_transaction_id IS NULL`).Scan(&orphanReversals); err != nil {
		return nil, database.MapError(err)
	}
	checks["orphan_reversals"] = int(orphanReversals)
	if orphanReversals > 0 {
		add("orphan_reversals", finding{Kind: "orphan_reversal", Entity: "ledger", EntityID: "orphan_reversals", Ref: "orphan_reversals", Severity: "critical", Detail: fmt.Sprintf("%d reversal postings without an original transaction", orphanReversals)})
	}

	// 5. Reservation/payout consistency: active payouts (pending or
	// processing) must carry a reserve posting.
	rows, err = tx.Query(ctx, `SELECT p.id FROM payouts p
		WHERE p.status IN ('pending','processing')
		  AND NOT EXISTS (SELECT 1 FROM ledger_transactions lt
			WHERE lt.reference = 'payout_reserve:' || p.id::text
			   OR lt.reference LIKE 'payout_reserve_retry:' || p.id::text || ':%')
		ORDER BY p.id LIMIT $1`, maxFindingsPerCheck)
	if err != nil {
		return nil, database.MapError(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		add("reservation_without_posting", finding{Kind: "reservation_without_posting", Entity: "payout", EntityID: id.String(), Ref: id.String(), Severity: "critical", Detail: "active payout has no reserve posting"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}

	// 5b. Reserve amount vs payout amount for active payouts.
	rows, err = tx.Query(ctx, `SELECT p.id FROM payouts p
		WHERE p.status IN ('pending','processing')
		  AND EXISTS (SELECT 1 FROM ledger_transactions lt
			WHERE lt.reference = 'payout_reserve:' || p.id::text
			   OR lt.reference LIKE 'payout_reserve_retry:' || p.id::text || ':%')
		  AND COALESCE((SELECT SUM(e.amount_kobo) FROM ledger_transactions lt
			JOIN ledger_entries e ON e.transaction_id = lt.id
			WHERE (lt.reference = 'payout_reserve:' || p.id::text
			    OR lt.reference LIKE 'payout_reserve_retry:' || p.id::text || ':%')
			  AND e.direction = 'credit'), 0) <> p.amount_kobo
		ORDER BY p.id LIMIT $1`, maxFindingsPerCheck)
	if err != nil {
		return nil, database.MapError(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		add("reservation_amount_mismatch", finding{Kind: "reservation_amount_mismatch", Entity: "payout", EntityID: id.String(), Ref: id.String(), Severity: "critical", Detail: "reserve posting amount does not equal payout amount"})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}

	// 6. Provider attempt consistency: intent current attempt missing.
	var badAttempts int64
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM payment_intents i
		WHERE i.current_attempt_id IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM payment_attempts a WHERE a.id = i.current_attempt_id)`).Scan(&badAttempts); err != nil {
		return nil, database.MapError(err)
	}
	checks["attempt_inconsistency"] = int(badAttempts)
	if badAttempts > 0 {
		add("attempt_inconsistency", finding{Kind: "attempt_inconsistency", Entity: "payment_intent", EntityID: "attempt_inconsistency", Ref: "attempt_inconsistency", Severity: "high", Detail: fmt.Sprintf("%d intents reference a missing current attempt", badAttempts)})
	}

	// 7. Salary provenance counters vs entries (per collection user).
	if s.salaryID != nil {
		urows, err := tx.Query(ctx, `SELECT DISTINCT user_id FROM wallets WHERE type='collection' ORDER BY user_id LIMIT 1000`)
		if err != nil {
			return nil, database.MapError(err)
		}
		var userIDs []uuid.UUID
		for urows.Next() {
			var id uuid.UUID
			if err := urows.Scan(&id); err != nil {
				urows.Close()
				return nil, database.MapError(err)
			}
			userIDs = append(userIDs, id)
		}
		urows.Close()
		if err := urows.Err(); err != nil {
			return nil, database.MapError(err)
		}
		for _, uid := range userIDs {
			rep, rerr := s.salaryID.ReconcileProvenance(ctx, tx, uid)
			if rerr != nil {
				return nil, rerr
			}
			if rep != nil && len(rep.Drifts) > 0 {
				add("provenance_drift", finding{Kind: "provenance_drift", Entity: "user", EntityID: uid.String(), Ref: uid.String(), Severity: "critical", Detail: "provenance counters/entries/deposit consumption drift detected"})
			}
		}
	}

	// 8. Audit chain integrity.
	if ok, badSeq, verr := rbac.VerifyChain(ctx, tx); verr != nil && ok {
		return nil, verr
	} else if !ok {
		_ = badSeq
		add("audit_chain_broken", finding{Kind: "audit_chain_broken", Entity: "audit_chain", EntityID: "audit_chain", Ref: "audit_chain", Severity: "critical", Detail: "protected audit hash chain verification failed"})
	} else {
		checks["audit_chain_broken"] = 0
	}

	// Informational snapshot counts (no discrepancies: legitimate
	// in-flight states, surfaced via existing opsalerts/recon).
	snapshotCounts = map[string]int{}
	for name, q := range map[string]string{
		"ambiguous_intents":  `SELECT COUNT(*) FROM payment_intents WHERE state='unknown'`,
		"open_discrepancies": `SELECT COUNT(*) FROM financial_discrepancies WHERE status='open'`,
		"queued_jobs":        `SELECT COUNT(*) FROM jobs WHERE status='queued'`,
		"dead_letter_jobs":   `SELECT COUNT(*) FROM jobs WHERE status='dead'`,
	} {
		var n int
		if err := tx.QueryRow(ctx, q).Scan(&n); err != nil {
			return nil, database.MapError(err)
		}
		snapshotCounts[name] = n
	}
	if err := tx.Rollback(ctx); err != nil {
		return nil, database.MapError(err)
	}

	critical := 0
	for _, f := range findings {
		if f.Severity == "critical" {
			critical++
		}
	}
	details, _ := json.Marshal(map[string]any{"checks": checks, "snapshot": snapshotCounts})

	res := &Result{Mode: s.mode, DriftCount: len(findings), CriticalCount: critical, Checks: checks}
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var runID uuid.UUID
		if err := tx.QueryRow(ctx, `INSERT INTO integrity_monitor_runs (mode, started_at, finished_at, drift_count, critical_count, details)
			VALUES ($1,$2,now(),$3,$4,$5::jsonb) RETURNING id`,
			s.mode, started, len(findings), critical, string(details)).Scan(&runID); err != nil {
			return database.MapError(err)
		}
		res.RunID = runID
		for _, f := range findings {
			if _, err := tx.Exec(ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, reference, severity, detail)
				VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (kind, entity, entity_id) DO NOTHING`,
				f.Kind, f.Entity, f.EntityID, f.Ref, f.Severity, f.Detail); err != nil {
				return database.MapError(err)
			}
		}
		if s.mode == ModeEnforce && critical > 0 && s.salaryID != nil {
			if err := s.salaryID.SetAutoDistributionSuspended(ctx, tx, true, "system:integrity_monitor", "financial invariant drift detected by integrity monitor"); err != nil {
				return err
			}
			if err := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
				ActorType: "system", Action: "financial.integrity_suspension",
				TargetType: "system_control", TargetID: salaryid.AutoDistributionSuspendedKey,
				Outcome: rbac.AuditSuccess, ReasonCode: "invariant_drift",
				Metadata: map[string]any{"count": critical},
			}); err != nil {
				return err
			}
			res.Suspended = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(findings) > 0 {
		s.log.Warn("integrity monitor findings", "run_id", res.RunID, "drift", len(findings), "critical", critical, "mode", s.mode, "suspended", res.Suspended)
	}
	return res, nil
}
