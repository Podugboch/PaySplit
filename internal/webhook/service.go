// Package webhook ingests signed provider callbacks durably and processes them
// asynchronously through the job queue. A webhook is acknowledged only after
// its event and processing job are committed in the same transaction.
package webhook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// JobProcessWebhook is the queue job type that processes a stored event.
const JobProcessWebhook = "process_webhook"

// Repository persists webhook event receipts.
type Repository struct {
	cipher *dataprotection.Cipher
}

// NewRepository returns a webhook repository.
func NewRepository() *Repository { return &Repository{} }

// NewRepositoryWithCipher returns a repository that encrypts raw payloads
// at rest and stores only a redacted projection in the payload column
// (Phase 12). A nil cipher preserves legacy plaintext storage (dev wiring).
func NewRepositoryWithCipher(c *dataprotection.Cipher) *Repository { return &Repository{cipher: c} }

const webhookPayloadPurpose = "webhook_payload"

func webhookRecordID(provider, eventID string) string { return provider + "|" + eventID }

// Record stores an event unless already seen. With a cipher configured,
// the raw payload is stored only encrypted (payload_encrypted, bound by
// AAD to provider|event_id) and `payload` holds the redacted projection
// preserving references/amounts/statuses needed as evidence. Without a
// cipher the legacy plaintext behaviour is retained for dev wiring.
func (r *Repository) Record(ctx context.Context, q database.Querier, provider, eventID, eventType, payloadHash string, payload []byte, signatureKid string) (uuid.UUID, bool, bool, bool, string, error) {
	stored := payload
	var enc *string
	if r.cipher != nil {
		ct, err := r.cipher.Encrypt(webhookPayloadPurpose, webhookRecordID(provider, eventID), "payload", string(payload))
		if err != nil {
			return uuid.Nil, false, false, false, "", err
		}
		enc = &ct
		stored = dataprotection.RedactJSON(payload)
	}
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256, payload, payload_encrypted, status, signature_kid)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, 'processing', $7)
		ON CONFLICT (provider, event_id) DO NOTHING
		RETURNING id`, provider, eventID, eventType, payloadHash, string(stored), enc, signatureKid).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			// Existing event: distinguish exact duplicate from a
			// conflicting payload under the same identity (§10).
			var existingID uuid.UUID
			var existingHash string
			if serr := q.QueryRow(ctx, `SELECT id, payload_sha256 FROM webhook_events WHERE provider=$1 AND event_id=$2`, provider, eventID).Scan(&existingID, &existingHash); serr != nil {
				return uuid.Nil, false, false, false, "", database.MapError(serr)
			}
			if existingHash != payloadHash {
				tag, uerr := q.Exec(ctx, `UPDATE webhook_events SET conflict_detected_at=now(), updated_at=now() WHERE id=$1 AND conflict_detected_at IS NULL`, existingID)
				if uerr != nil {
					return uuid.Nil, false, false, false, "", database.MapError(uerr)
				}
				return existingID, false, true, tag.RowsAffected() > 0, existingHash, nil
			}
			return existingID, false, false, false, existingHash, nil
		}
		return uuid.Nil, false, false, false, "", database.MapError(err)
	}
	return id, true, false, false, "", nil
}

// HasConflict reports whether a conflicting payload was recorded
// for this event (Phase 17 §F containment: processing must skip).
func (r *Repository) HasConflict(ctx context.Context, q database.Querier, id uuid.UUID) (bool, error) {
	var conflict bool
	err := q.QueryRow(ctx, `SELECT conflict_detected_at IS NOT NULL FROM webhook_events WHERE id=$1`, id).Scan(&conflict)
	return conflict, database.MapError(err)
}

// Status returns the processing state of an event.
func (r *Repository) Status(ctx context.Context, q database.Querier, provider, eventID string) (uuid.UUID, string, error) {
	var id uuid.UUID
	var status string
	err := q.QueryRow(ctx, `SELECT id, status FROM webhook_events WHERE provider = $1 AND event_id = $2`, provider, eventID).Scan(&id, &status)
	return id, status, database.MapError(err)
}

// Load returns an event's provider, payload and processing state. When
// an encrypted payload is present it is decrypted (fail closed on any
// authentication failure); legacy plaintext rows load as-is.
func (r *Repository) Load(ctx context.Context, q database.Querier, id uuid.UUID) (string, string, []byte, int, error) {
	var provider, status, eventID string
	var payload []byte
	var encrypted *string
	var attempts int
	err := q.QueryRow(ctx, `SELECT provider, event_id, status, payload, payload_encrypted, attempts FROM webhook_events WHERE id = $1`, id).
		Scan(&provider, &eventID, &status, &payload, &encrypted, &attempts)
	if err != nil {
		return "", "", nil, 0, database.MapError(err)
	}
	if encrypted != nil && *encrypted != "" {
		if r.cipher == nil {
			return "", "", nil, 0, fmt.Errorf("webhook payload is encrypted but no cipher is configured")
		}
		pt, derr := r.cipher.Decrypt(webhookPayloadPurpose, webhookRecordID(provider, eventID), "payload", *encrypted)
		if derr != nil {
			return "", "", nil, 0, derr
		}
		payload = []byte(pt)
	}
	return provider, status, payload, attempts, nil
}

// PurgeExpiredRawPayloads wipes encrypted raw payloads past retention for
// processed events, excluding events tied to deposits still awaiting
// evidence (legal/dispute safeguard). Redacted projections and hashes
// are retained.
func (r *Repository) PurgeExpiredRawPayloads(ctx context.Context, q database.Querier, olderThan time.Time) (int64, error) {
	tag, err := q.Exec(ctx, `UPDATE webhook_events we
		SET payload_encrypted = NULL, payload_purged_at = now(), updated_at = now()
		WHERE we.payload_encrypted IS NOT NULL
		  AND we.status = 'processed'
		  AND we.processed_at < $1
		  AND NOT EXISTS (
		    SELECT 1 FROM salary_deposits sd
		    WHERE (we.event_id = sd.provider_reference OR we.event_id LIKE '%:' || sd.provider_reference)
		      AND (sd.classification_status = 'pending_evidence'
		        OR EXISTS (SELECT 1 FROM financial_discrepancies fd
		                   WHERE fd.entity_id = sd.id::text AND fd.status = 'open')))`, olderThan)
	if err != nil {
		return 0, database.MapError(err)
	}
	return tag.RowsAffected(), nil
}

// SetJob links an event to its processing job.
func (r *Repository) SetJob(ctx context.Context, q database.Querier, id, jobID uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE webhook_events SET job_id = $2, updated_at = now() WHERE id = $1`, id, jobID)
	return database.MapError(err)
}

// Mark records a processing outcome.
func (r *Repository) Mark(ctx context.Context, q database.Querier, id uuid.UUID, status, errMsg string) error {
	var e *string
	if errMsg != "" {
		e = &errMsg
	}
	if status == "processed" {
		_, err := q.Exec(ctx, `UPDATE webhook_events SET status = 'processed', error = NULL,
			processed_at = now(), updated_at = now() WHERE id = $1`, id)
		return database.MapError(err)
	}
	_, err := q.Exec(ctx, `UPDATE webhook_events SET status = $2, error = $3,
		attempts = attempts + 1, updated_at = now() WHERE id = $1`, id, status, e)
	return database.MapError(err)
}

// Event is a webhook receipt row for administration.
type Event struct {
	ID          uuid.UUID  `json:"id"`
	Provider    string     `json:"provider"`
	EventID     string     `json:"event_id"`
	EventType   string     `json:"event_type"`
	Status      string     `json:"status"`
	Attempts    int        `json:"attempts"`
	Error       *string    `json:"error,omitempty"`
	JobID       *uuid.UUID `json:"job_id,omitempty"`
	ReceivedAt  time.Time  `json:"received_at"`
	ProcessedAt *time.Time `json:"processed_at,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// List returns recent events for administration.
func (r *Repository) List(ctx context.Context, q database.Querier, limit int) ([]Event, error) {
	rows, err := q.Query(ctx, `SELECT id, provider, event_id, event_type, status, attempts, error,
		job_id, received_at, processed_at, updated_at
		FROM webhook_events ORDER BY received_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Event, 0)
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.Provider, &e.EventID, &e.EventType, &e.Status, &e.Attempts,
			&e.Error, &e.JobID, &e.ReceivedAt, &e.ProcessedAt, &e.UpdatedAt); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, e)
	}
	return out, database.MapError(rows.Err())
}

// StaleEvent is a stored event awaiting a new processing job.
type StaleEvent struct {
	ID       uuid.UUID
	Provider string
}

// ListStale returns events that need a new processing job.
func (r *Repository) ListStale(ctx context.Context, q database.Querier, olderThan time.Time, maxAttempts, limit int) ([]StaleEvent, error) {
	rows, err := q.Query(ctx, `SELECT we.id, we.provider FROM webhook_events we
		WHERE we.status IN ('processing', 'failed') AND we.updated_at < $2 AND we.attempts < $3
		  AND NOT EXISTS (
		    SELECT 1 FROM jobs j WHERE j.id = we.job_id AND j.status IN ('queued', 'running')
		  )
		ORDER BY we.updated_at LIMIT $1`, limit, olderThan, maxAttempts)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]StaleEvent, 0)
	for rows.Next() {
		var e StaleEvent
		if err := rows.Scan(&e.ID, &e.Provider); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, e)
	}
	return out, database.MapError(rows.Err())
}

// Service processes Paystack callbacks.
type Service struct {
	db              *database.DB
	repo            *Repository
	payout          *payout.Service
	users           *user.Repository
	queue           *worker.Queue
	verifier        gateway.WebhookVerifier
	transactions    gateway.TransactionService
	maxAttempts     int
	requireVerifier bool
	log             *slog.Logger
}

// SetRequireTransactionVerifier (Phase 18 §3.2): in production the
// dedicated-channel signed-webhook-only fallback is forbidden;
// missing independent verification defers (error/retry) instead of
// crediting on callback evidence alone.
func (s *Service) SetRequireTransactionVerifier(v bool) { s.requireVerifier = v }

// NewService wires webhook processing.
func NewService(db *database.DB, repo *Repository, payoutSvc *payout.Service, users *user.Repository,
	queue *worker.Queue, verifier gateway.WebhookVerifier, transactions gateway.TransactionService,
	maxAttempts int, log *slog.Logger) *Service {
	return &Service{db: db, repo: repo, payout: payoutSvc, users: users, queue: queue,
		verifier: verifier, transactions: transactions, maxAttempts: maxAttempts, log: log}
}

type paystackEvent struct {
	Event string `json:"event"`
	Data  struct {
		ID            int64  `json:"id"`
		Reference     string `json:"reference"`
		Amount        int64  `json:"amount"`
		Status        string `json:"status"`
		PaidAt        string `json:"paid_at"`
		TransferCode  string `json:"transfer_code"`
		Reason        string `json:"reason"`
		FailureReason string `json:"failure_reason"`
		Customer      struct {
			Email        string `json:"email"`
			CustomerCode string `json:"customer_code"`
		} `json:"customer"`
		Authorization struct {
			Channel                   string `json:"channel"`
			ReceiverBankAccountNumber string `json:"receiver_bank_account_number"`
			ReceiverBank              string `json:"receiver_bank"`
			SenderName                string `json:"sender_name"`
			SenderBank                string `json:"sender_bank"`
			SenderBankAccountNumber   string `json:"sender_bank_account_number"`
			Narration                 string `json:"narration"`
		} `json:"authorization"`
	} `json:"data"`
}

// kidVerifier is implemented by provider adapters that can report
// which signing key matched (audit-safe key id only, never the secret).
type kidVerifier interface {
	VerifyWebhookWithKid(body []byte, headers http.Header) (string, bool)
}

var rejectionAuditMu sync.Mutex
var rejectionAuditLast = map[string]time.Time{}

// auditSignatureRejection records a throttled (≤1/min/provider/process)
// protected audit event for signature failures. Best-effort: the
// rejection itself is never weakened by audit failure.
func auditSignatureRejection(ctx context.Context, db *database.DB, provider string) {
	rejectionAuditMu.Lock()
	last := rejectionAuditLast[provider]
	rejectionAuditLast[provider] = time.Now()
	rejectionAuditMu.Unlock()
	if time.Since(last) < time.Minute {
		return
	}
	_ = db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorType: "system", Action: "webhook.signature_rejected",
			TargetType: "webhook", TargetID: provider,
			Outcome: rbac.AuditDenied, ReasonCode: "invalid_signature",
			Metadata: map[string]any{"provider": provider},
		})
	})
}

func auditWebhookTx(ctx context.Context, tx pgx.Tx, action, targetType, targetID, reason string, meta map[string]any) error {
	return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
		ActorType: "system", Action: action, TargetType: targetType, TargetID: targetID,
		Outcome: rbac.AuditSuccess, ReasonCode: reason, Metadata: meta,
	})
}

// recordWebhookConflict inserts the contradictory-evidence discrepancy
// (same-ID different-payload) inside the ingest transaction. The
// original event row and evidence are preserved untouched.
func recordWebhookConflict(ctx context.Context, tx pgx.Tx, provider, eventID, existingHash, newHash string) error {
	detail := "existing_sha256=" + existingHash + " conflicting_sha256=" + newHash
	if _, err := tx.Exec(ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, reference, severity, detail)
		VALUES ('webhook_payload_mismatch','webhook_event',$1,$1,'high',$2)
		ON CONFLICT (kind, entity, entity_id) DO NOTHING`, eventID, detail); err != nil {
		return database.MapError(err)
	}
	return auditWebhookTx(ctx, tx, "webhook.conflict_detected", "webhook_event", eventID, "payload_mismatch", map[string]any{
		"provider": provider, "event_id": eventID, "conflict_category": "same_id_different_payload",
	})
}

// HandlePaystack verifies the signature, durably stores the event and enqueues
// its processing job in one transaction. It returns only after commit.
func (s *Service) HandlePaystack(ctx context.Context, body []byte, headers http.Header) error {
	var kid string
	verified := false
	if kv, ok := s.verifier.(kidVerifier); ok && s.verifier != nil {
		kid, verified = kv.VerifyWebhookWithKid(body, headers)
	} else if s.verifier != nil {
		verified = s.verifier.VerifyWebhook(body, headers)
	}
	if !verified {
		auditSignatureRejection(ctx, s.db, "paystack")
		return ErrInvalidSignature
	}
	var ev paystackEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return ErrInvalidPayload
	}
	if ev.Event == "" || ev.Data.Reference == "" {
		return ErrInvalidPayload
	}
	eventID := ev.Data.Reference
	if ev.Data.ID != 0 {
		eventID = ev.Event + ":" + ev.Data.Reference
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])

	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		id, inserted, conflict, isNewConflict, existingHash, err := s.repo.Record(ctx, tx, "paystack", eventID, ev.Event, hash, body, kid)
		if err != nil {
			return err
		}
		if conflict {
			if isNewConflict {
				return recordWebhookConflict(ctx, tx, "paystack", eventID, existingHash, hash)
			}
			return nil // repeat conflict delivery: already quarantined + audited once
		}
		if !inserted {
			return auditWebhookTx(ctx, tx, "webhook.duplicate", "webhook_event", id.String(), "exact_duplicate", map[string]any{
				"provider": "paystack", "event_id": eventID, "event_type": ev.Event, "signature_kid": kid,
			})
		}
		jobID, err := s.queue.EnqueueReturningID(ctx, tx, JobProcessWebhook,
			map[string]string{"event_id": id.String()}, time.Now())
		if err != nil {
			return err
		}
		if err := s.repo.SetJob(ctx, tx, id, jobID); err != nil {
			return err
		}
		return auditWebhookTx(ctx, tx, "webhook.accepted", "webhook_event", id.String(), "accepted", map[string]any{
			"provider": "paystack", "event_id": eventID, "event_type": ev.Event, "signature_kid": kid,
		})
	})
	if err != nil {
		return err
	}
	s.log.Info("webhook_persisted", "provider", "paystack", "event", ev.Event, "reference", ev.Data.Reference)
	return nil
}

// ProcessEvent applies a stored event. It is idempotent: processed events are
// acknowledged without reprocessing. Failures are recorded for the job retry.
func (s *Service) ProcessEvent(ctx context.Context, eventID uuid.UUID) error {
	provider, status, payload, attempts, err := s.repo.Load(ctx, s.db.Pool, eventID)
	if err != nil {
		return err
	}
	if provider != "paystack" {
		return nil
	}
	if status == "processed" {
		return nil
	}
	if conflict, cerr := s.repo.HasConflict(ctx, s.db.Pool, eventID); cerr != nil {
		return cerr
	} else if conflict {
		// §F: conflicting evidence quarantines the original event —
		// no financial effect from either payload.
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "conflicting payload quarantined")
		return nil
	}
	if attempts >= s.maxAttempts {
		return s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "webhook attempt cap reached")
	}
	var ev paystackEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "invalid stored payload")
		return ErrInvalidPayload
	}
	if err := s.process(payout.WithSourceWebhookEvent(ctx, eventID), &ev, payload); err != nil {
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", err.Error())
		s.log.Error("webhook_processing_failed", "event_id", eventID, "error", err)
		return err
	}
	s.log.Info("webhook_processed", "event_id", eventID, "event", ev.Event)
	return s.repo.Mark(ctx, s.db.Pool, eventID, "processed", "")
}

// WebhookRawPayloadRetention is the provisional engineering default for
// encrypted raw webhook payloads past processing (Phase 12). DESTRUCTIVE
// retention is disabled unless the operator explicitly enables it
// (PAYLOAD_RETENTION_ENABLED=true): the purge query itself excludes
// unresolved evidence, but enabling deletion also requires policy
// approval for legal-hold scope — see the Phase 12 report.
const WebhookRawPayloadRetention = 30 * 24 * time.Hour

// RetentionEnabled gates destructive payload purges. Wired from config
// at startup; tests/operator tooling may flip it explicitly.
var RetentionEnabled = false

// PurgeExpiredRawPayloads wipes encrypted raw payloads past retention
// when destructive retention is enabled; otherwise it is a no-op.
func (s *Service) PurgeExpiredRawPayloads(ctx context.Context) (int64, error) {
	if !RetentionEnabled {
		return 0, nil
	}
	return s.repo.PurgeExpiredRawPayloads(ctx, s.db.Pool, time.Now().Add(-WebhookRawPayloadRetention))
}

// RequeueStale re-enqueues events whose processing job disappeared or died.
func (s *Service) RequeueStale(ctx context.Context, olderThan time.Time, limit int) (int, error) {
	ids, err := s.repo.ListStale(ctx, s.db.Pool, olderThan, s.maxAttempts, limit)
	if err != nil {
		return 0, err
	}
	for _, e := range ids {
		if err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			jobID, err := s.queue.EnqueueReturningID(ctx, tx, jobTypeFor(e.Provider),
				map[string]string{"event_id": e.ID.String()}, time.Now())
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE webhook_events SET job_id = $2, status = 'processing', updated_at = now()
				WHERE id = $1`, e.ID, jobID)
			return database.MapError(err)
		}); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// Replay re-enqueues an event for manual recovery. Processed events are left
// untouched (no unsafe replay of financial effects).
// ReplayTx replays inside the caller's transaction (Phase 13 privileged path).
func (s *Service) ReplayTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	provider, status, _, _, err := s.repo.Load(ctx, tx, id)
	if err != nil {
		return err
	}
	if status == "processed" {
		return errors.New("webhook: event already processed")
	}
	jobID, err := s.queue.EnqueueReturningID(ctx, tx, jobTypeFor(provider),
		map[string]string{"event_id": id.String()}, time.Now())
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE webhook_events SET job_id = $2, status = 'processing', updated_at = now()
		WHERE id = $1`, id, jobID)
	return database.MapError(err)
}

func (s *Service) Replay(ctx context.Context, id uuid.UUID) error {
	provider, status, _, _, err := s.repo.Load(ctx, s.db.Pool, id)
	if err != nil {
		return err
	}
	if status == "processed" {
		return errors.New("webhook: event already processed")
	}
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		jobID, err := s.queue.EnqueueReturningID(ctx, tx, jobTypeFor(provider),
			map[string]string{"event_id": id.String()}, time.Now())
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE webhook_events SET job_id = $2, status = 'processing', updated_at = now()
			WHERE id = $1`, id, jobID)
		return database.MapError(err)
	})
}

// List returns recent webhook events.
func (s *Service) List(ctx context.Context, limit int) ([]Event, error) {
	return s.repo.List(ctx, s.db.Pool, limit)
}

func (s *Service) process(ctx context.Context, ev *paystackEvent, raw []byte) error {
	switch ev.Event {
	case "charge.success":
		return s.processCharge(ctx, ev, raw)
	case "transfer.success", "transfer.failed", "transfer.reversed":
		status := map[string]string{
			"transfer.success": "success", "transfer.failed": "failed", "transfer.reversed": "reversed",
		}[ev.Event]
		reason := ev.Data.Reason
		if ev.Data.FailureReason != "" {
			reason = ev.Data.FailureReason
		}
		return s.payout.HandleTransferEventChecked(ctx, "paystack", ev.Data.Reference, status, reason, ev.Data.Amount, ev.Data.Amount != 0)
	default:
		if salaryid.EvaluateWebhookReversalEvidence(ev.Event) {
			// Unverified reversal-like evidence: incident only, no debits.
			s.payout.ReportUnverifiedReversalEvidence(ctx, uuid.Nil, ev.Data.Reference,
				"unverified reversal-like paystack event "+ev.Event)
		}
		s.log.Info("ignored paystack event", "event", ev.Event)
		return nil
	}
}

func (s *Service) processCharge(ctx context.Context, ev *paystackEvent, raw []byte) error {
	if ev.Data.Amount <= 0 {
		return ErrInvalidPayload
	}
	u, err := s.users.GetByEmail(ctx, s.db.Pool, ev.Data.Customer.Email)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			s.log.Error("salary webhook for unknown customer", "reference", ev.Data.Reference)
			return nil
		}
		return err
	}

	// Attribution: a successful transaction belonging to a customer is NOT
	// proof that the money landed in their dedicated salary collection
	// account. The documented DVA charge carries channel=dedicated_nuban and
	// receiver_bank_account_number; without them the transaction is verified
	// independently. Anything that cannot be attributed is quarantined as a
	// discrepancy and never credited or split.
	channel := ev.Data.Authorization.Channel
	receiver := ev.Data.Authorization.ReceiverBankAccountNumber
	// Sender evidence snapshot (Phase 10C.2): best available at record
	// time; the verified record (below or via enrichment) is authoritative
	// for classification. Raw sender account numbers are fingerprinted
	// by the salaryid service and never persisted.
	snap := salaryid.EvidenceSnapshot{
		Provider:            "paystack",
		SenderName:          ev.Data.Authorization.SenderName,
		SenderBank:          ev.Data.Authorization.SenderBank,
		SenderAccountNumber: ev.Data.Authorization.SenderBankAccountNumber,
		Narration:           ev.Data.Authorization.Narration,
	}
	if channel != "" && channel != "dedicated_nuban" {
		s.payout.RecordDiscrepancy(ctx, "non_salary_payment", "transaction", ev.Data.Reference,
			ev.Data.Reference, "medium", "collection channel is not a dedicated virtual account transfer")
		return nil
	}
	if channel == "" || receiver == "" {
		if s.transactions == nil {
			if s.requireVerifier {
				return errors.New("webhook: transaction verifier required in production; deferring credit")
			}
			s.payout.RecordDiscrepancy(ctx, "missing_attribution", "transaction", ev.Data.Reference,
				ev.Data.Reference, "high", "authorization missing and no transaction verifier configured")
			return nil
		}
		v, verr := s.transactions.VerifyTransaction(ctx, ev.Data.Reference)
		if verr != nil {
			// Could not verify: the job retries; nothing is credited.
			return verr
		}
		if v == nil || v.Status != gateway.DepositSuccess || v.AmountKobo != ev.Data.Amount {
			s.payout.RecordDiscrepancy(ctx, "verification_mismatch", "transaction", ev.Data.Reference,
				ev.Data.Reference, "high", "webhook does not match its verified transaction")
			return nil
		}
		if v.Currency != "" && v.Currency != "NGN" {
			s.payout.RecordDiscrepancy(ctx, "unsupported_currency", "transaction", ev.Data.Reference,
				ev.Data.Reference, "medium", "verified transaction currency is not NGN")
			return nil
		}
		channel, receiver = v.Channel, v.ReceiverAccountNumber
		if snap.SenderName == "" {
			snap.SenderName = v.SenderName
		}
		if snap.SenderBank == "" {
			snap.SenderBank = v.SenderBank
		}
		if snap.SenderAccountNumber == "" {
			snap.SenderAccountNumber = v.SenderBankAccountNumber
		}
		if snap.Narration == "" {
			snap.Narration = v.Narration
		}
	}
	if channel != "dedicated_nuban" {
		s.payout.RecordDiscrepancy(ctx, "non_salary_payment", "transaction", ev.Data.Reference,
			ev.Data.Reference, "medium", "collection channel is not a dedicated virtual account transfer")
		return nil
	}
	if receiver == "" {
		s.payout.RecordDiscrepancy(ctx, "missing_attribution", "transaction", ev.Data.Reference,
			ev.Data.Reference, "high", "dedicated transfer without receiver account number")
		return nil
	}
	ok, err := s.payout.ValidateDepositAttribution(ctx, u.ID, receiver)
	if err != nil {
		return err
	}
	if !ok {
		s.payout.RecordDiscrepancy(ctx, "unmatched_deposit", "transaction", ev.Data.Reference,
			ev.Data.Reference, "high", "dedicated transfer was not received by this customer's collection account")
		return nil
	}

	if s.transactions == nil && s.requireVerifier {
		// Production (§3.2): never credit on signed-webhook evidence
		// alone when independent verification is mandatory.
		return errors.New("webhook: transaction verifier required in production; deferring credit")
	}
	// Canonical cross-check (§H, mandatory when a verifier is
	// configured): the independently verified transaction's
	// amount/status/currency must match the signed webhook exactly.
	// Verification *unavailability* defers via job retry (returns the
	// error) rather than trusting the callback alone; deployments
	// without a verifier configured retain signed-webhook +
	// receiver-attribution evidence (documented residual).
	if s.transactions != nil {
		v, verr := s.transactions.VerifyTransaction(ctx, ev.Data.Reference)
		if verr != nil {
			return verr
		}
		if v == nil || v.Status != gateway.DepositSuccess || v.AmountKobo != ev.Data.Amount {
			s.payout.RecordDiscrepancy(ctx, "verification_mismatch", "transaction", ev.Data.Reference,
				ev.Data.Reference, "high", "webhook amount/status does not match verified transaction")
			return nil
		}
		if v.Currency != "" && v.Currency != "NGN" {
			s.payout.RecordDiscrepancy(ctx, "unsupported_currency", "transaction", ev.Data.Reference,
				ev.Data.Reference, "medium", "verified transaction currency is not NGN")
			return nil
		}
	}

	var paidAt *time.Time
	if ev.Data.PaidAt != "" {
		if t, err := time.Parse(time.RFC3339, ev.Data.PaidAt); err == nil {
			paidAt = &t
		}
	}
	_, err = s.payout.RecordDeposit(ctx, u.ID, ev.Data.Amount, ev.Data.Reference, paidAt, json.RawMessage(raw), snap)
	return err
}

// jobTypeFor returns the processing job for a provider.
func jobTypeFor(provider string) string {
	if provider == "monnify" {
		return JobProcessMonnifyWebhook
	}
	return JobProcessWebhook
}

// Errors returned by the webhook service.
var (
	ErrInvalidSignature = errors.New("invalid webhook signature")
	ErrInvalidPayload   = errors.New("invalid webhook payload")
)
