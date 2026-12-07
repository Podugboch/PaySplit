package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Domain errors returned by the auth service.
var (
	ErrEmailTaken         = errors.New("email is already registered")
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrEmailNotVerified   = errors.New("email address is not verified")
	ErrAccountInactive    = errors.New("account is not active")
	ErrInvalidToken       = errors.New("invalid or expired token")
	ErrWeakPassword       = errors.New("password does not meet the minimum requirements")
	ErrInvalidEmail       = errors.New("invalid email address")
	ErrValidation         = errors.New("validation failed")
)

// Notifier sends transactional auth emails. The notification package
// implements it; tests can use NopNotifier.
type Notifier interface {
	SendEmailVerification(ctx context.Context, u *user.User, token string) error
	SendPasswordReset(ctx context.Context, u *user.User, token string) error
}

// NopNotifier discards auth emails (used when email is not configured).
type NopNotifier struct{}

// SendEmailVerification implements Notifier.
func (NopNotifier) SendEmailVerification(context.Context, *user.User, string) error { return nil }

// SendPasswordReset implements Notifier.
func (NopNotifier) SendPasswordReset(context.Context, *user.User, string) error { return nil }

// WalletProvisioner creates a new user's wallets and ledger accounts inside the
// registration transaction.
type WalletProvisioner interface {
	Provision(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error
}

// ServiceConfig holds auth policy.
type ServiceConfig struct {
	PasswordMinLength         int
	EmailVerificationRequired bool
	AppName                   string
	BaseURL                   string
}

// Service implements the authentication use cases.
type Service struct {
	db       *database.DB
	users    *user.Repository
	repo     *Repository
	hasher   *PasswordHasher
	tokens   *TokenManager
	notifier Notifier
	wallets  WalletProvisioner
	log      *slog.Logger
	cfg      ServiceConfig
	dummy    string
}

// NewService wires the auth service. wallets may be nil in tests that do not
// need wallet provisioning.
func NewService(db *database.DB, users *user.Repository, repo *Repository, hasher *PasswordHasher,
	tokens *TokenManager, notifier Notifier, wallets WalletProvisioner, log *slog.Logger, cfg ServiceConfig) *Service {
	if notifier == nil {
		notifier = NopNotifier{}
	}
	dummy, _ := hasher.Hash("paysplit-timing-equalizer-not-a-real-password")
	return &Service{
		db: db, users: users, repo: repo, hasher: hasher, tokens: tokens,
		notifier: notifier, wallets: wallets, log: log, cfg: cfg, dummy: dummy,
	}
}

// RegisterInput is the registration payload.
type RegisterInput struct {
	Email     string
	Password  string
	FirstName string
	LastName  string
	Phone     *string
}

// Register creates a user, their wallets and an email-verification token.
func (s *Service) Register(ctx context.Context, in RegisterInput) (*user.User, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if _, err := mail.ParseAddress(email); err != nil || !strings.Contains(email, "@") {
		return nil, ErrInvalidEmail
	}
	if len(in.Password) < s.cfg.PasswordMinLength {
		return nil, ErrWeakPassword
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}

	u := &user.User{
		Email:        email,
		PasswordHash: hash,
		FirstName:    strings.TrimSpace(in.FirstName),
		LastName:     strings.TrimSpace(in.LastName),
		Phone:        in.Phone,
	}

	var rawToken string
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.users.Create(ctx, tx, u); err != nil {
			if errors.Is(err, database.ErrConflict) {
				return ErrEmailTaken
			}
			return err
		}
		if s.wallets != nil {
			if err := s.wallets.Provision(ctx, tx, u.ID); err != nil {
				return err
			}
		}
		raw, hash, err := NewOneTimeToken()
		if err != nil {
			return err
		}
		rawToken = raw
		return s.repo.CreateOneTimeToken(ctx, tx, u.ID, PurposeEmailVerification, hash, time.Now().Add(24*time.Hour))
	})
	if err != nil {
		return nil, err
	}

	if err := s.notifier.SendEmailVerification(ctx, u, rawToken); err != nil {
		s.log.Error("send verification email failed", "user_id", u.ID, "error", err)
	}
	return u, nil
}

// TokenPair is an access/refresh token response.
type TokenPair struct {
	AccessToken  string     `json:"access_token"`
	RefreshToken string     `json:"refresh_token"`
	TokenType    string     `json:"token_type"`
	ExpiresIn    int        `json:"expires_in"`
	ExpiresAt    time.Time  `json:"expires_at"`
	User         *user.User `json:"user"`
}

// Login authenticates a user and starts a refresh-token family.
func (s *Service) Login(ctx context.Context, email, password, userAgent, ip string) (*TokenPair, error) {
	u, err := s.users.GetByEmail(ctx, s.db.Pool, email)
	if err != nil {
		// Burn comparable time when the account does not exist.
		s.hasher.Verify(password, s.dummy)
		return nil, ErrInvalidCredentials
	}
	if !s.hasher.Verify(password, u.PasswordHash) {
		return nil, ErrInvalidCredentials
	}
	if u.Status != "active" {
		return nil, ErrAccountInactive
	}
	if s.cfg.EmailVerificationRequired && !u.EmailVerified() {
		return nil, ErrEmailNotVerified
	}

	access, exp, err := s.tokens.GenerateAccessToken(u)
	if err != nil {
		return nil, err
	}
	raw, hash, err := s.tokens.NewRefreshToken()
	if err != nil {
		return nil, err
	}
	family := uuid.New()
	if _, err := s.repo.CreateRefreshToken(ctx, s.db.Pool, u.ID, family, hash,
		time.Now().Add(s.tokens.RefreshTTL()), userAgent, ip); err != nil {
		return nil, err
	}
	return &TokenPair{
		AccessToken: access, RefreshToken: raw, TokenType: "Bearer",
		ExpiresIn: int(s.tokens.AccessTTL().Seconds()), ExpiresAt: exp, User: u,
	}, nil
}

// Refresh rotates a refresh token. Reuse of an already-rotated token revokes
// the whole family.
func (s *Service) Refresh(ctx context.Context, rawRefresh, userAgent, ip string) (*TokenPair, error) {
	hash := s.tokens.HashRefreshToken(rawRefresh)
	var pair *TokenPair
	invalid := false
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		t, err := s.repo.GetRefreshTokenForUpdate(ctx, tx, hash)
		if err != nil {
			invalid = true
			return nil
		}
		if t.RevokedAt != nil {
			// Token reuse: assume theft and revoke the family. The transaction
			// must commit, so the error is reported after it.
			if err := s.repo.RevokeFamily(ctx, tx, t.FamilyID); err != nil {
				return err
			}
			invalid = true
			return nil
		}
		if time.Now().After(t.ExpiresAt) {
			invalid = true
			return nil
		}
		u, err := s.users.GetByID(ctx, tx, t.UserID)
		if err != nil || u.Status != "active" {
			invalid = true
			return nil
		}
		access, exp, err := s.tokens.GenerateAccessToken(u)
		if err != nil {
			return err
		}
		newRaw, newHash, err := s.tokens.NewRefreshToken()
		if err != nil {
			return err
		}
		newID, err := s.repo.CreateRefreshToken(ctx, tx, u.ID, t.FamilyID, newHash,
			time.Now().Add(s.tokens.RefreshTTL()), userAgent, ip)
		if err != nil {
			return err
		}
		if err := s.repo.RevokeRefreshToken(ctx, tx, t.ID, &newID); err != nil {
			return err
		}
		pair = &TokenPair{
			AccessToken: access, RefreshToken: newRaw, TokenType: "Bearer",
			ExpiresIn: int(s.tokens.AccessTTL().Seconds()), ExpiresAt: exp, User: u,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if invalid {
		return nil, ErrInvalidToken
	}
	return pair, nil
}

// Logout revokes the family of the presented refresh token. It is idempotent.
func (s *Service) Logout(ctx context.Context, rawRefresh string) error {
	hash := s.tokens.HashRefreshToken(rawRefresh)
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		t, err := s.repo.GetRefreshTokenForUpdate(ctx, tx, hash)
		if err != nil {
			return nil
		}
		return s.repo.RevokeFamily(ctx, tx, t.FamilyID)
	})
}

// VerifyEmail consumes an email-verification token.
func (s *Service) VerifyEmail(ctx context.Context, rawToken string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		userID, err := s.repo.ConsumeOneTimeToken(ctx, tx, PurposeEmailVerification, HashOneTimeToken(rawToken))
		if err != nil {
			return ErrInvalidToken
		}
		return s.users.SetEmailVerified(ctx, tx, userID)
	})
}

// ResendVerification issues a fresh verification email. Unknown or already
// verified emails are silently ignored.
func (s *Service) ResendVerification(ctx context.Context, email string) error {
	u, err := s.users.GetByEmail(ctx, s.db.Pool, email)
	if err != nil || u.EmailVerified() {
		return nil
	}
	raw, hash, err := NewOneTimeToken()
	if err != nil {
		return err
	}
	if err := s.repo.CreateOneTimeToken(ctx, s.db.Pool, u.ID, PurposeEmailVerification, hash, time.Now().Add(24*time.Hour)); err != nil {
		return err
	}
	return s.notifier.SendEmailVerification(ctx, u, raw)
}

// ForgotPassword issues a password-reset email. It never reveals whether the
// account exists.
func (s *Service) ForgotPassword(ctx context.Context, email string) error {
	u, err := s.users.GetByEmail(ctx, s.db.Pool, email)
	if err != nil {
		return nil
	}
	raw, hash, err := NewOneTimeToken()
	if err != nil {
		return err
	}
	if err := s.repo.CreateOneTimeToken(ctx, s.db.Pool, u.ID, PurposePasswordReset, hash, time.Now().Add(time.Hour)); err != nil {
		return err
	}
	if err := s.notifier.SendPasswordReset(ctx, u, raw); err != nil {
		s.log.Error("send password reset email failed", "user_id", u.ID, "error", err)
	}
	return nil
}

// ResetPassword consumes a reset token, changes the password and revokes every
// existing session.
func (s *Service) ResetPassword(ctx context.Context, rawToken, newPassword string) error {
	if len(newPassword) < s.cfg.PasswordMinLength {
		return ErrWeakPassword
	}
	hash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		userID, err := s.repo.ConsumeOneTimeToken(ctx, tx, PurposePasswordReset, HashOneTimeToken(rawToken))
		if err != nil {
			return ErrInvalidToken
		}
		if err := s.users.UpdatePassword(ctx, tx, userID, hash); err != nil {
			return err
		}
		return s.repo.RevokeAllForUser(ctx, tx, userID)
	})
}

// ParseAccessToken implements middleware.TokenParser.
func (s *Service) ParseAccessToken(token string) (middleware.Principal, error) {
	return s.tokens.ParseAccessToken(token)
}

// String renders a token pair without secrets (for logs).
func (p *TokenPair) String() string {
	return fmt.Sprintf("token pair for user %s", p.User.ID)
}
