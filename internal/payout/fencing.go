package payout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrStaleWorker refuses a financial mutation attempted without a
// valid execution origin or under a superseded/expired/mismatched
// worker claim (Phase 18 fencing; acceptance-hardened origin model).
var ErrStaleWorker = worker.ErrStaleWorker

var fenceAuditMu sync.Mutex
var fenceAuditLast time.Time

// auditFenceRefusal records a throttled (≤1/min/process) protected
// audit for origin/fencing refusals, best-effort in its own tx (the
// refusing tx rolls back, so in-tx audit would be lost).
func (s *Service) auditFenceRefusal(ctx context.Context, reason string) {
	fenceAuditMu.Lock()
	last := fenceAuditLast
	fenceAuditLast = time.Now()
	fenceAuditMu.Unlock()
	if time.Since(last) < time.Minute {
		return
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = s.db.WithTx(actx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return rbac.AppendAudit(actx, tx, rbac.AuditEvent{
			ActorType: "system", Action: "worker.fencing_refused",
			TargetType: "job", TargetID: "financial_mutation",
			Outcome: rbac.AuditDenied, ReasonCode: "stale_or_missing_authority",
			Metadata: map[string]any{"drift_kind": reason},
		})
	})
}

// fence re-validates execution origin / worker authority inside the
// caller's transaction. It must be called before any other lock in
// the tx so the jobs row is always first in the global lock order.
// Missing origin is refused (Phase 18 acceptance §A): a worker that
// drops its context cannot masquerade as API execution.
func (s *Service) fence(ctx context.Context, tx pgx.Tx) error {
	if err := worker.ValidateAuthorityInTx(ctx, tx); err != nil {
		if errors.Is(err, worker.ErrStaleWorker) {
			s.log.Warn("execution-origin/fencing refusal", "error", err)
			s.auditFenceRefusal(ctx, "origin_or_token")
			return ErrStaleWorker
		}
		return err
	}
	return nil
}

// fenceTarget is fence + exact job-target binding for worker origin:
// the durable job payload must name this mutation's target
// (deposit_id / payout_id / schedule_id / event_id), derived from
// the jobs row under the same FOR UPDATE lock — never from
// caller-supplied identifiers alone. Webhook-origin settlement is
// bound by resolving the event payload reference to the payout's
// provider attempt. API/internal origins skip payload binding
// (principal/ownership enforced by the service).
func (s *Service) fenceTarget(ctx context.Context, tx pgx.Tx, kind string, id uuid.UUID) error {
	a, isWorker := worker.AuthorityFromContext(ctx)
	if !isWorker {
		return s.fence(ctx, tx)
	}
	check := func(payload json.RawMessage) error {
		switch a.JobType {
		case JobProcessPayout:
			if kind != "payout" {
				return fmt.Errorf("%w: process_payout authority cannot perform %s mutation", ErrStaleWorker, kind)
			}
			var p struct {
				PayoutID string `json:"payout_id"`
			}
			if err := json.Unmarshal(payload, &p); err != nil || p.PayoutID != id.String() {
				return fmt.Errorf("%w: job payload payout_id does not match mutation target", ErrStaleWorker)
			}
			return nil
		case JobProcessSalaryDeposit, salaryid.JobClassifySalaryDeposit:
			if kind != "deposit" {
				return fmt.Errorf("%w: deposit job authority cannot perform %s mutation", ErrStaleWorker, kind)
			}
			var p struct {
				DepositID string `json:"deposit_id"`
			}
			if err := json.Unmarshal(payload, &p); err != nil || p.DepositID != id.String() {
				return fmt.Errorf("%w: job payload deposit_id does not match mutation target", ErrStaleWorker)
			}
			return nil
		case "run_schedule": // scheduler.JobRunSchedule (literal: avoid import cycle)
			if kind != "schedule" {
				return fmt.Errorf("%w: schedule authority cannot perform %s mutation", ErrStaleWorker, kind)
			}
			var p struct {
				ScheduleID string `json:"schedule_id"`
			}
			if err := json.Unmarshal(payload, &p); err != nil || p.ScheduleID != id.String() {
				return fmt.Errorf("%w: job payload schedule_id does not match mutation target", ErrStaleWorker)
			}
			return nil
		case "process_webhook", "process_monnify_webhook":
			var p struct {
				EventID string `json:"event_id"`
			}
			if err := json.Unmarshal(payload, &p); err != nil || p.EventID == "" {
				return fmt.Errorf("%w: malformed webhook job payload", ErrStaleWorker)
			}
			switch kind {
			case "webhook_event":
				if p.EventID != id.String() {
					return fmt.Errorf("%w: job payload event_id does not match mutation target", ErrStaleWorker)
				}
				return nil
			case "payout":
				// Resolve the event's provider reference (durable
				// stored payload) and require a matching attempt
				// for this payout's intent.
				var ref string
				err := tx.QueryRow(ctx, `SELECT COALESCE(payload->'data'->>'reference', payload->>'reference', '')
					FROM webhook_events WHERE id = $1`, p.EventID).Scan(&ref)
				if err != nil || ref == "" {
					return fmt.Errorf("%w: webhook event reference unresolved for payout binding", ErrStaleWorker)
				}
				var ok bool
				err = tx.QueryRow(ctx, `SELECT EXISTS(
					SELECT 1 FROM payment_attempts a
					JOIN payment_intents i ON i.id = a.intent_id
					JOIN payouts py ON py.id = i.payout_id
					WHERE py.id = $1 AND a.provider_reference = $2)`, id, ref).Scan(&ok)
				if err != nil || !ok {
					return fmt.Errorf("%w: webhook event does not name an attempt of this payout", ErrStaleWorker)
				}
				return nil
			default:
				return fmt.Errorf("%w: webhook authority cannot perform %s mutation", ErrStaleWorker, kind)
			}
		default:
			return fmt.Errorf("%w: job type %q may not perform financial mutations", ErrStaleWorker, a.JobType)
		}
	}
	if err := worker.ValidateAuthorityTargetInTx(ctx, tx, check); err != nil {
		if errors.Is(err, worker.ErrStaleWorker) {
			s.log.Warn("execution-origin/fencing refusal (target)", "error", err)
			s.auditFenceRefusal(ctx, "target_binding")
			return ErrStaleWorker
		}
		return err
	}
	return nil
}

type sourceWebhookEventKey struct{}

// WithSourceWebhookEvent records the originating webhook event row
// for deposit recording (Phase 18 conflict serialization).
func WithSourceWebhookEvent(ctx context.Context, eventID uuid.UUID) context.Context {
	return context.WithValue(ctx, sourceWebhookEventKey{}, eventID)
}

func sourceWebhookEvent(ctx context.Context) uuid.UUID {
	if id, ok := ctx.Value(sourceWebhookEventKey{}).(uuid.UUID); ok {
		return id
	}
	return uuid.Nil
}

// lockDepositWebhookSource locks (FOR UPDATE) the webhook event rows
// that could contradict this deposit — the recorded source event (if
// any) plus any event of the same provider whose identity embeds the
// provider reference — and reports whether any carries a committed
// conflict. Locking the original event row serializes against the
// conflict path, which UPDATEs that same row to stamp
// conflict_detected_at.
func (s *Service) lockDepositWebhookSource(ctx context.Context, tx pgx.Tx, provider, providerRef string, sourceID uuid.UUID) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT id, conflict_detected_at IS NOT NULL
		FROM webhook_events
		WHERE provider = $1
		  AND ($3 <> '00000000-0000-0000-0000-000000000000'::uuid AND id = $3
		       OR event_id = $2 OR event_id LIKE '%:' || $2)
		ORDER BY id FOR UPDATE`, provider, providerRef, sourceID)
	if err != nil {
		return false, database.MapError(err)
	}
	defer rows.Close()
	conflicted := false
	for rows.Next() {
		var id uuid.UUID
		var has bool
		if err := rows.Scan(&id, &has); err != nil {
			return false, database.MapError(err)
		}
		if has {
			conflicted = true
		}
	}
	if err := rows.Err(); err != nil {
		return false, database.MapError(err)
	}
	return conflicted, nil
}
