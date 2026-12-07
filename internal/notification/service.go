package notification

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/money"
	"github.com/Podugboch/PaySplit/internal/split"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
)

// Config holds presentation settings for emails.
type Config struct {
	AppName string
	AppURL  string
	From    string
}

// Service renders, stores and delivers notifications.
type Service struct {
	db     *database.DB
	repo   *Repository
	sender Sender
	log    *slog.Logger
	cfg    Config
}

// NewService wires notifications.
func NewService(db *database.DB, repo *Repository, sender Sender, log *slog.Logger, cfg Config) *Service {
	return &Service{db: db, repo: repo, sender: sender, log: log, cfg: cfg}
}

// Notify persists a message in the outbox.
func (s *Service) Notify(ctx context.Context, q database.Querier, userID *uuid.UUID, typ, recipient, subject, body string) (uuid.UUID, error) {
	n := &Notification{UserID: userID, Channel: "email", Type: typ, Recipient: recipient,
		Subject: subject, Body: body}
	if err := s.repo.Create(ctx, q, n); err != nil {
		return uuid.Nil, err
	}
	return n.ID, nil
}

// NotifyDeduped persists a notification deduplicated by key: repeats of
// the same logical event return the existing row (created=false) and
// never insert a second outbox row (Phase 10C.5).
func (s *Service) NotifyDeduped(ctx context.Context, q database.Querier, userID *uuid.UUID, typ, recipient, subject, body, dedupeKey string) (uuid.UUID, bool, error) {
	if dedupeKey == "" {
		id, err := s.Notify(ctx, q, userID, typ, recipient, subject, body)
		return id, err == nil, err
	}
	n := &Notification{UserID: userID, Channel: "email", Type: typ, Recipient: recipient,
		Subject: subject, Body: body, DedupeKey: &dedupeKey}
	created, err := s.repo.CreateDeduped(ctx, q, n)
	if err != nil {
		return uuid.Nil, false, err
	}
	return n.ID, created, nil
}

// EnqueuePayoutResultDeduped is EnqueuePayoutResult with an outbox dedupe
// key (same subject/body format).
func (s *Service) EnqueuePayoutResultDeduped(ctx context.Context, q database.Querier, u *user.User, amount int64, reference, status, reason, dedupeKey string) error {
	subject := fmt.Sprintf("Transfer %s", status)
	body := fmt.Sprintf(`Hello %s,

A transfer of %s (%s) is now %s.
%s
`, u.FirstName, money.Kobo(amount), reference, status, reason)
	_, _, err := s.NotifyDeduped(ctx, q, &u.ID, "payout_result", u.Email, subject, body, dedupeKey)
	return err
}

// Deliver attempts to send one notification. Failures are recorded for retry.
func (s *Service) Deliver(ctx context.Context, id uuid.UUID) error {
	n, err := s.repo.GetByID(ctx, s.db.Pool, id)
	if err != nil {
		return err
	}
	if n.Status == StatusSent {
		return nil
	}
	if err := s.sender.Send(ctx, s.cfg.From, n.Recipient, n.Subject, n.Body); err != nil {
		_ = s.repo.MarkFailed(ctx, s.db.Pool, id, err.Error())
		return err
	}
	return s.repo.MarkSent(ctx, s.db.Pool, id, nil)
}

// DeliverPending retries queued notifications.
func (s *Service) DeliverPending(ctx context.Context, limit, maxAttempts int) (int, error) {
	items, err := s.repo.ListRetryable(ctx, s.db.Pool, limit, maxAttempts)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, n := range items {
		if err := s.Deliver(ctx, n.ID); err != nil {
			s.log.Warn("notification delivery failed", "notification_id", n.ID, "type", n.Type, "error", err)
			continue
		}
		sent++
	}
	return sent, nil
}

func (s *Service) notifyNow(ctx context.Context, u *user.User, typ, subject, body string) error {
	id, err := s.Notify(ctx, s.db.Pool, &u.ID, typ, u.Email, subject, body)
	if err != nil {
		return err
	}
	return s.Deliver(ctx, id)
}

// SendEmailVerification implements auth.Notifier.
func (s *Service) SendEmailVerification(ctx context.Context, u *user.User, token string) error {
	subject := fmt.Sprintf("Verify your %s email", s.cfg.AppName)
	body := fmt.Sprintf(`Hello %s,

Welcome to %s. Verify your email address to activate your account.

Verification token:
%s

If you did not create this account, you can ignore this email.
`, u.FirstName, s.cfg.AppName, token)
	return s.notifyNow(ctx, u, "email_verification", subject, body)
}

// SendPasswordReset implements auth.Notifier.
func (s *Service) SendPasswordReset(ctx context.Context, u *user.User, token string) error {
	subject := fmt.Sprintf("Reset your %s password", s.cfg.AppName)
	body := fmt.Sprintf(`Hello %s,

We received a request to reset your %s password.

Password reset token (valid for one hour):
%s

If you did not request this, ignore this email; your password will not change.
`, u.FirstName, s.cfg.AppName, token)
	return s.notifyNow(ctx, u, "password_reset", subject, body)
}

// SendKYCStatus implements kyc.Notifier.
func (s *Service) SendKYCStatus(ctx context.Context, u *user.User, status string, tier int) error {
	subject := fmt.Sprintf("%s KYC status: %s", s.cfg.AppName, status)
	body := fmt.Sprintf(`Hello %s,

Your identity verification status is now "%s". Current verification tier: %d.

Tier limits are shown in your account dashboard.
`, u.FirstName, status, tier)
	return s.notifyNow(ctx, u, "kyc_status", subject, body)
}

// EnqueueSplitResult stores a split summary inside the caller's transaction.
func (s *Service) EnqueueSplitResult(ctx context.Context, q database.Querier, u *user.User, e *split.Execution) error {
	subject := fmt.Sprintf("Salary split %s", e.Status)
	body := fmt.Sprintf(`Hello %s,

Your salary split has been processed.

Incoming:      %s
Allocated:     %s
Kept in wallet: %s
Reference:     %s
Status:        %s
`, u.FirstName, money.Kobo(e.IncomingAmountKobo), money.Kobo(e.TotalAllocatedKobo),
		money.Kobo(e.RemainderKobo), e.Reference, e.Status)
	_, err := s.Notify(ctx, q, &u.ID, "split_result", u.Email, subject, body)
	return err
}

// EnqueuePayoutResult stores a payout outcome inside the caller's transaction.
func (s *Service) EnqueuePayoutResult(ctx context.Context, q database.Querier, u *user.User, amount int64, reference, status, reason string) error {
	subject := fmt.Sprintf("Transfer %s", status)
	body := fmt.Sprintf(`Hello %s,

A transfer of %s (%s) is now %s.
%s
`, u.FirstName, money.Kobo(amount), reference, status, reason)
	_, err := s.Notify(ctx, q, &u.ID, "payout_result", u.Email, subject, body)
	return err
}
