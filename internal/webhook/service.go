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
	"log/slog"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// JobProcessWebhook is the queue job type that processes a stored event.
const JobProcessWebhook = "process_webhook"

// Repository persists webhook event receipts.
type Repository struct{}

// NewRepository returns a webhook repository.
func NewRepository() *Repository { return &Repository{} }

// Record stores an event (with its raw payload) unless already seen. It
// returns the event row id and whether it was newly inserted.
func (r *Repository) Record(ctx context.Context, q database.Querier, provider, eventID, eventType, payloadHash string, payload []byte) (uuid.UUID, bool, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256, payload, status)
		VALUES ($1, $2, $3, $4, $5::jsonb, 'processing')
		ON CONFLICT (provider, event_id) DO NOTHING
		RETURNING id`, provider, eventID, eventType, payloadHash, string(payload)).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			return uuid.Nil, false, nil
		}
		return uuid.Nil, false, database.MapError(err)
	}
	return id, true, nil
}

// Status returns the processing state of an event.
func (r *Repository) Status(ctx context.Context, q database.Querier, provider, eventID string) (uuid.UUID, string, error) {
	var id uuid.UUID
	var status string
	err := q.QueryRow(ctx, `SELECT id, status FROM webhook_events WHERE provider = $1 AND event_id = $2`, provider, eventID).Scan(&id, &status)
	return id, status, database.MapError(err)
}

// Load returns an event's provider, stored payload and processing state.
func (r *Repository) Load(ctx context.Context, q database.Querier, id uuid.UUID) (string, string, []byte, int, error) {
	var provider, status string
	var payload []byte
	var attempts int
	err := q.QueryRow(ctx, `SELECT provider, status, payload, attempts FROM webhook_events WHERE id = $1`, id).
		Scan(&provider, &status, &payload, &attempts)
	return provider, status, payload, attempts, database.MapError(err)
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
	db           *database.DB
	repo         *Repository
	payout       *payout.Service
	users        *user.Repository
	queue        *worker.Queue
	verifier     gateway.WebhookVerifier
	transactions gateway.TransactionService
	maxAttempts  int
	log          *slog.Logger
}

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

// HandlePaystack verifies the signature, durably stores the event and enqueues
// its processing job in one transaction. It returns only after commit.
func (s *Service) HandlePaystack(ctx context.Context, body []byte, signature string) error {
	if s.verifier == nil || !s.verifier.VerifyWebhook(body, http.Header{"X-Paystack-Signature": []string{signature}}) {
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
		id, inserted, err := s.repo.Record(ctx, tx, "paystack", eventID, ev.Event, hash, body)
		if err != nil || !inserted {
			return err
		}
		jobID, err := s.queue.EnqueueReturningID(ctx, tx, JobProcessWebhook,
			map[string]string{"event_id": id.String()}, time.Now())
		if err != nil {
			return err
		}
		return s.repo.SetJob(ctx, tx, id, jobID)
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
	if attempts >= s.maxAttempts {
		return s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "webhook attempt cap reached")
	}
	var ev paystackEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "invalid stored payload")
		return ErrInvalidPayload
	}
	if err := s.process(ctx, &ev, payload); err != nil {
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", err.Error())
		s.log.Error("webhook_processing_failed", "event_id", eventID, "error", err)
		return err
	}
	s.log.Info("webhook_processed", "event_id", eventID, "event", ev.Event)
	return s.repo.Mark(ctx, s.db.Pool, eventID, "processed", "")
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
		return s.payout.HandleTransferEvent(ctx, ev.Data.Reference, status, reason)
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
