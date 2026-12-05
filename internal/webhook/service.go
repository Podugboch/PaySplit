// Package webhook ingests signed provider callbacks exactly once.
package webhook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists webhook event receipts.
type Repository struct{}

// NewRepository returns a webhook repository.
func NewRepository() *Repository { return &Repository{} }

// Record stores an event unless already seen. It returns the event row id and
// whether it was newly inserted.
func (r *Repository) Record(ctx context.Context, q database.Querier, provider, eventID, eventType, payloadHash string) (uuid.UUID, bool, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (provider, event_id) DO NOTHING
		RETURNING id`, provider, eventID, eventType, payloadHash).Scan(&id)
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

// Mark updates an event's processing outcome.
func (r *Repository) Mark(ctx context.Context, q database.Querier, id uuid.UUID, status, errMsg string) error {
	var e *string
	if errMsg != "" {
		e = &errMsg
	}
	_, err := q.Exec(ctx, `UPDATE webhook_events SET status = $2, error = $3, processed_at = now() WHERE id = $1`, id, status, e)
	return database.MapError(err)
}

// Service processes Paystack callbacks.
type Service struct {
	db     *database.DB
	repo   *Repository
	payout *payout.Service
	users  *user.Repository
	secret string
	log    *slog.Logger
}

// NewService wires webhook processing.
func NewService(db *database.DB, repo *Repository, payoutSvc *payout.Service, users *user.Repository, secret string, log *slog.Logger) *Service {
	return &Service{db: db, repo: repo, payout: payoutSvc, users: users, secret: secret, log: log}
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
			Email string `json:"email"`
		} `json:"customer"`
	} `json:"data"`
}

// HandlePaystack verifies the signature, deduplicates the event and applies it.
// Delivery is at-least-once; every downstream operation is idempotent.
func (s *Service) HandlePaystack(ctx context.Context, body []byte, signature string) error {
	if !paystack.VerifyWebhookSignature(body, signature, s.secret) {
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

	id, inserted, err := s.repo.Record(ctx, s.db.Pool, "paystack", eventID, ev.Event, hash)
	if err != nil {
		return err
	}
	if !inserted {
		existingID, status, err := s.repo.Status(ctx, s.db.Pool, "paystack", eventID)
		if err != nil {
			return err
		}
		if status == "processed" {
			return nil // duplicate delivery
		}
		id = existingID
	}

	err = s.process(ctx, &ev, body)
	if err != nil {
		// Record the failure but let the provider retry.
		_ = s.repo.Mark(context.Background(), s.db.Pool, id, "failed", err.Error())
		return err
	}
	return s.repo.Mark(ctx, s.db.Pool, id, "processed", "")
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
			// The money arrived for an unknown customer. Nothing can be
			// credited safely; record and alert rather than retry forever.
			s.log.Error("salary webhook for unknown customer", "reference", ev.Data.Reference)
			return nil
		}
		return err
	}
	var paidAt *time.Time
	if ev.Data.PaidAt != "" {
		if t, err := time.Parse(time.RFC3339, ev.Data.PaidAt); err == nil {
			paidAt = &t
		}
	}
	_, err = s.payout.RecordDeposit(ctx, u.ID, ev.Data.Amount, ev.Data.Reference, paidAt, json.RawMessage(raw))
	return err
}

// Errors returned by the webhook service.
var (
	ErrInvalidSignature = errors.New("invalid webhook signature")
	ErrInvalidPayload   = errors.New("invalid webhook payload")
)
