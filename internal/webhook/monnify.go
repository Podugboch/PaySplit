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
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// JobProcessMonnifyWebhook processes a stored Monnify event.
const JobProcessMonnifyWebhook = "process_monnify_webhook"

// MonnifyService ingests and processes Monnify webhooks durably.
type MonnifyService struct {
	db              *database.DB
	repo            *Repository
	queue           *worker.Queue
	verifier        gateway.WebhookVerifier
	normalizer      gateway.WebhookNormalizer
	payout          *payout.Service
	transactions    gateway.TransactionService
	maxAttempts     int
	requireVerifier bool
	log             *slog.Logger
}

// SetRequireTransactionVerifier mirrors the Paystack service (Phase 18 §3.2).
func (s *MonnifyService) SetRequireTransactionVerifier(v bool) { s.requireVerifier = v }

// NewMonnifyService wires Monnify webhook processing.
func NewMonnifyService(db *database.DB, repo *Repository, queue *worker.Queue,
	verifier gateway.WebhookVerifier, normalizer gateway.WebhookNormalizer,
	payoutSvc *payout.Service, transactions gateway.TransactionService, maxAttempts int, log *slog.Logger) *MonnifyService {
	return &MonnifyService{db: db, repo: repo, queue: queue, verifier: verifier, normalizer: normalizer,
		payout: payoutSvc, transactions: transactions, maxAttempts: maxAttempts, log: log}
}

// Handle verifies the signature, stores the event and enqueues its job in one
// transaction. It returns only after commit, so Monnify can retry failures.
func (s *MonnifyService) Handle(ctx context.Context, body []byte, signature string) error {
	if s.verifier == nil || !s.verifier.VerifyWebhook(body, http.Header{"Monnify-Signature": []string{signature}}) {
		auditSignatureRejection(ctx, s.db, "monnify")
		return ErrInvalidSignature
	}
	ev, err := s.normalizer.NormalizeWebhook(body)
	if err != nil {
		return ErrInvalidPayload
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		id, inserted, conflict, isNewConflict, existingHash, err := s.repo.Record(ctx, tx, "monnify", ev.EventID, ev.RawType, hash, body, "")
		if err != nil {
			return err
		}
		if conflict {
			if isNewConflict {
				return recordWebhookConflict(ctx, tx, "monnify", ev.EventID, existingHash, hash)
			}
			return nil
		}
		if !inserted {
			return auditWebhookTx(ctx, tx, "webhook.duplicate", "webhook_event", id.String(), "exact_duplicate", map[string]any{
				"provider": "monnify", "event_id": ev.EventID, "event_type": ev.RawType,
			})
		}
		jobID, err := s.queue.EnqueueReturningID(ctx, tx, JobProcessMonnifyWebhook,
			map[string]string{"event_id": id.String()}, time.Now())
		if err != nil {
			return err
		}
		if err := s.repo.SetJob(ctx, tx, id, jobID); err != nil {
			return err
		}
		return auditWebhookTx(ctx, tx, "webhook.accepted", "webhook_event", id.String(), "accepted", map[string]any{
			"provider": "monnify", "event_id": ev.EventID, "event_type": ev.RawType,
		})
	})
}

// ProcessEvent applies a stored Monnify event idempotently.
func (s *MonnifyService) ProcessEvent(ctx context.Context, eventID uuid.UUID) error {
	provider, status, payload, attempts, err := s.repo.Load(ctx, s.db.Pool, eventID)
	if err != nil {
		return err
	}
	if provider != "monnify" {
		return nil
	}
	if status == "processed" {
		return nil
	}
	if conflict, cerr := s.repo.HasConflict(ctx, s.db.Pool, eventID); cerr != nil {
		return cerr
	} else if conflict {
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "conflicting payload quarantined")
		return nil
	}
	if attempts >= s.maxAttempts {
		return s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "webhook attempt cap reached")
	}
	ev, err := s.normalizer.NormalizeWebhook(payload)
	if err != nil {
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", "invalid stored payload")
		return ErrInvalidPayload
	}
	ctx = payout.WithSourceWebhookEvent(ctx, eventID)
	switch ev.EventType {
	case "deposit.success":
		err = s.handleDeposit(ctx, ev, payload)
	case "transfer.success":
		err = s.handleTransfer(ctx, ev, "success")
	case "transfer.failed":
		err = s.handleTransfer(ctx, ev, "failed")
	case "transfer.reversed":
		err = s.handleTransfer(ctx, ev, "reversed")
	default:
		if salaryid.EvaluateWebhookReversalEvidence(ev.RawType) {
			s.payout.ReportUnverifiedReversalEvidence(ctx, uuid.Nil, ev.Reference,
				"unverified reversal-like monnify event "+ev.RawType)
		}
		s.log.Info("ignored monnify event", "event_type", ev.RawType)
	}
	if err != nil {
		_ = s.repo.Mark(ctx, s.db.Pool, eventID, "failed", err.Error())
		return err
	}
	return s.repo.Mark(ctx, s.db.Pool, eventID, "processed", "")
}

// handleDeposit credits a collection only with authoritative reserved-account
// attribution and a matching verified transaction.
func (s *MonnifyService) handleDeposit(ctx context.Context, ev *gateway.NormalizedEvent, raw []byte) error {
	if s.transactions == nil {
		if s.requireVerifier {
			return errors.New("webhook: transaction verifier required in production; deferring credit")
		}
		s.payout.RecordDiscrepancy(ctx, "missing_attribution", "transaction", ev.Reference,
			ev.Reference, "high", "no transaction verifier configured")
		return nil
	}
	v, err := s.transactions.VerifyTransaction(ctx, ev.Reference)
	if err != nil {
		return err // retried; nothing is credited
	}
	if v == nil || v.Status != gateway.DepositSuccess {
		s.payout.RecordDiscrepancy(ctx, "verification_mismatch", "transaction", ev.Reference,
			ev.Reference, "high", "webhook does not match a successful verified transaction")
		return nil
	}
	if v.Currency != "" && v.Currency != "NGN" {
		s.payout.RecordDiscrepancy(ctx, "unsupported_currency", "transaction", ev.Reference,
			ev.Reference, "medium", "verified transaction currency is not NGN")
		return nil
	}
	if ev.AmountKobo > 0 && ev.AmountKobo != v.AmountKobo {
		s.payout.RecordDiscrepancy(ctx, "verification_mismatch", "transaction", ev.Reference,
			ev.Reference, "high", "webhook amount differs from the verified transaction")
		return nil
	}
	if v.AccountReference != "" && ev.AccountReference != "" && v.AccountReference != ev.AccountReference {
		s.payout.RecordDiscrepancy(ctx, "attribution_mismatch", "transaction", ev.Reference,
			ev.Reference, "high", "webhook account reference differs from the verified transaction")
		return nil
	}
	accountRef := ev.AccountReference
	if accountRef == "" {
		s.payout.RecordDiscrepancy(ctx, "missing_attribution", "transaction", ev.Reference,
			ev.Reference, "high", "event carries no reserved account reference")
		return nil
	}
	userID, err := s.payout.CollectionAccountOwner(ctx, "monnify", accountRef)
	if err != nil {
		if err == database.ErrNotFound {
			s.payout.RecordDiscrepancy(ctx, "unmatched_deposit", "transaction", ev.Reference,
				ev.Reference, "high", "reserved account reference does not belong to an active PaySplit account")
			return nil
		}
		return err
	}
	snap := salaryid.EvidenceSnapshot{
		Provider: "monnify", SenderName: v.SenderName, Narration: v.Narration,
	}
	if snap.SenderName == "" {
		snap.SenderName = ev.SenderName
	}
	if snap.Narration == "" {
		snap.Narration = ev.Narration
	}
	created, err := s.payout.RecordDepositFrom(ctx, "monnify", userID, v.AmountKobo, v.Reference, v.PaidAt, json.RawMessage(raw), snap)
	if err != nil {
		return err
	}
	if created {
		s.log.Info("monnify_deposit_recorded", "reference", v.Reference, "user_id", userID)
	}
	return nil
}

// handleTransfer verifies the transfer with Monnify before applying anything.
// Ownership is enforced: only attempts created with Monnify are touched.
func (s *MonnifyService) handleTransfer(ctx context.Context, ev *gateway.NormalizedEvent, status string) error {
	return s.payout.HandleTransferEventChecked(ctx, "monnify", ev.Reference, status, ev.Reason, ev.AmountKobo, ev.AmountKobo != 0)
}
