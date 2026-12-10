package notification

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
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
	// TokenPepper derives the encryption key for persisted one-time
	// tokens. Production wiring always sets it (refresh pepper);
	// empty selects the legacy plaintext-body path for direct dev/test
	// wiring only.
	TokenPepper string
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
	body := n.Body
	if n.TokenCiphertext != nil && *n.TokenCiphertext != "" {
		tok, err := DecryptTokenAny(s.cfg.TokenPepper, n.ID.String(), n.Type, n.Recipient, n.Subject, "token_ciphertext", *n.TokenCiphertext)
		if err != nil {
			_ = s.repo.MarkFailed(ctx, s.db.Pool, id, dataprotection.RedactString(err.Error()))
			return err
		}
		body = strings.Replace(body, tokenPlaceholder, tok, 1)
	}
	if err := s.sender.Send(ctx, s.cfg.From, n.Recipient, n.Subject, body); err != nil {
		_ = s.repo.MarkFailed(ctx, s.db.Pool, id, dataprotection.RedactString(err.Error()))
		return err
	}
	// Ciphertext is retained (encrypted) until the underlying token
	// expires, so failed-delivery retries can still recover it; the
	// purge in DeliverPending wipes it afterwards.
	return s.repo.MarkSent(ctx, s.db.Pool, id, nil)
}

// NotificationBodyRetention is the provisional engineering default for
// terminal notification bodies (metadata is retained longer).
const NotificationBodyRetention = 90 * 24 * time.Hour

// PurgeExpiredBodies blanks terminal notification bodies past retention.
func (s *Service) PurgeExpiredBodies(ctx context.Context) (int64, error) {
	return s.repo.PurgeExpiredBodies(ctx, s.db.Pool, time.Now().Add(-NotificationBodyRetention))
}

// DeliverPending retries queued notifications.
func (s *Service) DeliverPending(ctx context.Context, limit, maxAttempts int) (int, error) {
	if n, err := s.PurgeExpiredBodies(ctx); err != nil {
		s.log.Error("purge expired notification bodies failed", "error", err)
	} else if n > 0 {
		s.log.Info("notification_bodies_purged", "count", n)
	}
	if err := s.repo.PurgeExpiredTokenCiphertexts(ctx, s.db.Pool); err != nil {
		s.log.Error("purge expired notification token ciphertexts failed", "error", err)
	}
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

// notifyNowWithToken persists an auth email whose body contains only the
// token placeholder; the real token is stored encrypted and substituted
// in memory at delivery (Phase 11). Without a configured pepper (dev/test
// direct wiring only) it falls back to the legacy plaintext-body path.
func (s *Service) notifyNowWithToken(ctx context.Context, u *user.User, typ, subject, body, token string) error {
	if s.cfg.TokenPepper == "" {
		return s.notifyNow(ctx, u, typ, subject, strings.Replace(body, tokenPlaceholder, token, 1))
	}
	recordID := uuid.New()
	ct, err := EncryptTokenForRecord(s.cfg.TokenPepper, recordID.String(), typ, u.Email, subject, "token_ciphertext", token)
	if err != nil {
		return err
	}
	// Callers pass body with tokenPlaceholder; the plaintext token never
	// enters the persisted row.
	n := &Notification{ID: recordID, UserID: &u.ID, Channel: "email", Type: typ, Recipient: u.Email,
		Subject: subject, Body: body, TokenCiphertext: &ct}
	if err := s.repo.CreateWithTokenCiphertext(ctx, s.db.Pool, n); err != nil {
		return err
	}
	return s.Deliver(ctx, n.ID)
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
`, u.FirstName, s.cfg.AppName, tokenPlaceholder)
	return s.notifyNowWithToken(ctx, u, "email_verification", subject, body, token)
}

// SendPasswordReset implements auth.Notifier.
func (s *Service) SendPasswordReset(ctx context.Context, u *user.User, token string) error {
	subject := fmt.Sprintf("Reset your %s password", s.cfg.AppName)
	body := fmt.Sprintf(`Hello %s,

We received a request to reset your %s password.

Password reset token (valid for one hour):
%s

If you did not request this, ignore this email; your password will not change.
`, u.FirstName, s.cfg.AppName, tokenPlaceholder)
	return s.notifyNowWithToken(ctx, u, "password_reset", subject, body, token)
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
