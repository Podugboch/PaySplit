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
	"github.com/Podugboch/PaySplit/internal/rbac"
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
	MFARequiredForPrivileged  bool
}

// MFAGate is the Phase 15 multi-stage-login surface (mfa.Service).
type MFAGate interface {
	LoginRequirement(ctx context.Context, userID uuid.UUID) (purpose string, required bool, err error)
	CreatePreauth(ctx context.Context, userID uuid.UUID, purpose string) (string, error)
}

// ErrMFARequired marks a login that completed the password stage but
// must finish MFA before any session is issued.
var ErrMFARequired = errors.New("auth: mfa required")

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
	mfaGate  MFAGate
	devices  DeviceEnroller
}

// SetDeviceEnroller wires Phase 16 device enrollment at login/MFA
// issuance and revocation on password reset.
func (s *Service) SetDeviceEnroller(d DeviceEnroller) { s.devices = d }

// SetMFAGate wires Phase 15 multi-stage login (nil = single-stage,
// dev/compat only; production wiring always sets it).
func (s *Service) SetMFAGate(g MFAGate) { s.mfaGate = g }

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
		raw, hash, err := s.tokens.NewOneTimeToken()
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
	// Phase 16 (never serialized): durable session id + server-issued
	// raw device id for handler Set-Cookie (empty when the client
	// already presented a device cookie).
	SessionID uuid.UUID `json:"-"`
	DeviceRaw string    `json:"-"`
}

// DeviceEnroller enrolls/revokes Phase 16 recognized devices
// (implemented by risk.Service; nil in legacy constructions).
type DeviceEnroller interface {
	EnrollDeviceTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, sessionID *uuid.UUID, label string) (string, uuid.UUID, error)
	RevokeAllDevicesTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error
}

type deviceRawCtxKey struct{}

// WithDeviceRaw carries the client-presented device cookie into the
// auth service (empty = none presented).
func WithDeviceRaw(ctx context.Context, raw string) context.Context {
	return context.WithValue(ctx, deviceRawCtxKey{}, raw)
}

func deviceRawFrom(ctx context.Context) string {
	if v, ok := ctx.Value(deviceRawCtxKey{}).(string); ok {
		return v
	}
	return ""
}

// Login authenticates a user and starts a refresh-token family bound to
// a durable session row (Phase 11). Failed attempts are throttled
// per-account in PostgreSQL (multi-instance safe) with progressive
// delays and a short, non-extending temporary lock; all credential
// failures return the same generic error.
func (s *Service) Login(ctx context.Context, email, password, userAgent, ip string) (*TokenPair, error) {
	pair, _, _, err := s.LoginOrMFA(ctx, email, password, userAgent, ip)
	if err != nil {
		return nil, err
	}
	if pair == nil {
		return nil, ErrMFARequired
	}
	return pair, nil
}

// LoginOrMFA is Login with Phase 15 multi-stage support: after a
// successful password check, users who must complete MFA (active
// factor holders, or privileged users under the mandatory-MFA policy)
// receive NO session — instead a durable short-lived pre-auth
// challenge (returned raw once) that only the factor-completion
// endpoints can redeem. Password-stage failures remain generic.
func (s *Service) LoginOrMFA(ctx context.Context, email, password, userAgent, ip string) (pair *TokenPair, preauth string, purpose string, err error) {
	locked, err := s.throttleLocked(ctx, email)
	if err != nil {
		return nil, "", "", err // fail closed: cannot establish throttle state
	}
	if locked {
		s.hasher.Verify(password, s.dummy)
		s.auditAuth(ctx, nil, "auth.login", rbac.AuditDenied, "throttled", ip)
		return nil, "", "", ErrInvalidCredentials
	}
	fail := func() (*TokenPair, string, string, error) {
		failures, ferr := s.recordLoginFailure(ctx, email)
		if ferr != nil {
			return nil, "", "", ferr
		}
		s.auditAuth(ctx, nil, "auth.login", rbac.AuditFailure, "invalid_credentials", ip)
		s.applyLoginDelay(ctx, failures)
		return nil, "", "", ErrInvalidCredentials
	}
	u, err := s.users.GetByEmail(ctx, s.db.Pool, email)
	if err != nil {
		// Burn comparable time when the account does not exist.
		s.hasher.Verify(password, s.dummy)
		return fail()
	}
	if !s.hasher.Verify(password, u.PasswordHash) {
		return fail()
	}
	if u.Status != "active" {
		return nil, "", "", ErrAccountInactive
	}
	if s.cfg.EmailVerificationRequired && !u.EmailVerified() {
		return nil, "", "", ErrEmailNotVerified
	}
	if err := s.repo.ResetLoginFailures(ctx, s.db.Pool, s.emailHash(email)); err != nil {
		return nil, "", "", err
	}
	// Phase 15: password success alone never issues a session for
	// users who must complete MFA.
	if s.mfaGate != nil {
		purpose2, required, gerr := s.mfaGate.LoginRequirement(ctx, u.ID)
		if gerr != nil {
			return nil, "", "", gerr
		}
		if required {
			rawPre, cerr := s.mfaGate.CreatePreauth(ctx, u.ID, purpose2)
			if cerr != nil {
				return nil, "", "", cerr
			}
			s.auditAuth(ctx, &u.ID, "auth.login_mfa_challenge", rbac.AuditSuccess, "", ip)
			return nil, rawPre, purpose2, nil
		}
	}

	raw, hash, err := s.tokens.NewRefreshToken()
	if err != nil {
		return nil, "", "", err
	}
	family := uuid.New()
	refreshExp := time.Now().Add(s.tokens.RefreshTTL())
	access, exp, err := s.tokens.GenerateAccessTokenForSession(u, family, u.TokenVersion)
	if err != nil {
		return nil, "", "", err
	}
	var enrolledRaw string
	if err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.repo.CreateSession(ctx, tx, family, u.ID, u.TokenVersion, refreshExp); err != nil {
			return err
		}
		if _, err := s.repo.CreateRefreshToken(ctx, tx, u.ID, family, hash, refreshExp, userAgent, ip); err != nil {
			return err
		}
		// Phase 16: enroll a server-issued device when the client
		// presented none (handler sets the HttpOnly cookie).
		if s.devices != nil && deviceRawFrom(ctx) == "" {
			rawDev, _, derr := s.devices.EnrollDeviceTx(ctx, tx, u.ID, &family, "")
			if derr != nil {
				return derr
			}
			enrolledRaw = rawDev
		}
		return s.auditAuthTx(ctx, tx, &u.ID, &family, "auth.login", rbac.AuditSuccess, "", ip)
	}); err != nil {
		return nil, "", "", err
	}
	return &TokenPair{
		AccessToken: access, RefreshToken: raw, TokenType: "Bearer",
		ExpiresIn: int(s.tokens.AccessTTL().Seconds()), ExpiresAt: exp, User: u,
		SessionID: family, DeviceRaw: enrolledRaw,
	}, "", "", nil
}

// IssueSessionForMFA issues a durable AAL2 session after a completed
// pre-auth MFA stage (TOTP / WebAuthn / recovery / bootstrap enroll).
// authTime is the password-stage time; strong time is now.
func (s *Service) IssueSessionForMFA(ctx context.Context, userID uuid.UUID, authTime time.Time, method string, factorID *uuid.UUID) (*TokenPair, error) {
	return s.IssueSessionForMFAWithMeta(ctx, userID, authTime, method, factorID, "", "", "")
}

// IssueSessionForMFAWithMeta is IssueSessionForMFA recording the
// trusted request UA/IP on the MFA-issued refresh token (Phase 16 fix
// for previously-empty UA/IP on MFA sessions; values come from the
// existing trusted-proxy request context in the handler).
func (s *Service) IssueSessionForMFAWithMeta(ctx context.Context, userID uuid.UUID, authTime time.Time, method string, factorID *uuid.UUID, userAgent, ip, deviceRaw string) (*TokenPair, error) {
	u, err := s.users.GetByID(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, err
	}
	if u.Status != "active" {
		return nil, ErrAccountInactive
	}
	raw, hash, err := s.tokens.NewRefreshToken()
	if err != nil {
		return nil, err
	}
	family := uuid.New()
	refreshExp := time.Now().Add(s.tokens.RefreshTTL())
	access, exp, err := s.tokens.GenerateAccessTokenForSessionAssurance(u, family, u.TokenVersion, 2, "pwd,"+method, authTime)
	if err != nil {
		return nil, err
	}
	var enrolledRaw string
	if err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO auth_sessions
			(id, user_id, token_version, expires_at, aal, amr, auth_time, strong_auth_time, strong_method, strong_factor_id, assurance_policy_version, recovery_epoch)
			VALUES ($1,$2,$3,$4,2,$5,$6,now(),$7,$8,1, COALESCE((SELECT epoch FROM recovery_state WHERE id = true), 0))`,
			family, u.ID, u.TokenVersion, refreshExp, "pwd,"+method, authTime, method, factorID); err != nil {
			return database.MapError(err)
		}
		if _, err := s.repo.CreateRefreshToken(ctx, tx, u.ID, family, hash, refreshExp, userAgent, ip); err != nil {
			return err
		}
		if s.devices != nil && deviceRaw == "" {
			rawDev, derr := func() (string, error) {
				r, _, e := s.devices.EnrollDeviceTx(ctx, tx, u.ID, &family, "")
				return r, e
			}()
			if derr != nil {
				return derr
			}
			enrolledRaw = rawDev
		}
		return s.auditAuthTx(ctx, tx, &u.ID, &family, "auth.login", rbac.AuditSuccess, "", ip)
	}); err != nil {
		return nil, err
	}
	return &TokenPair{
		AccessToken: access, RefreshToken: raw, TokenType: "Bearer",
		ExpiresIn: int(s.tokens.AccessTTL().Seconds()), ExpiresAt: exp, User: u,
		SessionID: family, DeviceRaw: enrolledRaw,
	}, nil
}

// VerifyPassword re-checks a password (Phase 15 enrollment re-entry).
func (s *Service) VerifyPassword(ctx context.Context, userID uuid.UUID, password string) (bool, error) {
	u, err := s.users.GetByID(ctx, s.db.Pool, userID)
	if err != nil {
		return false, err
	}
	return s.hasher.Verify(password, u.PasswordHash), nil
}

// RevokeAllSessions invalidates every access + refresh session for a user
// (password reset/change, compromise response). It bumps the account
// token version and revokes session rows + refresh families atomically.
func (s *Service) RevokeAllSessions(ctx context.Context, userID uuid.UUID) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.users.BumpTokenVersion(ctx, tx, userID); err != nil {
			return err
		}
		if err := s.repo.RevokeAllForUser(ctx, tx, userID); err != nil {
			return err
		}
		if err := s.repo.RevokeAllSessionsForUser(ctx, tx, userID); err != nil {
			return err
		}
		return s.auditAuthTx(ctx, tx, &userID, nil, "auth.sessions_revoked_all", rbac.AuditSuccess, "", "")
	})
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
			// Token reuse: assume theft and revoke the family AND its
			// durable session. The transaction must commit, so the
			// error is reported after it.
			if err := s.repo.RevokeFamily(ctx, tx, t.FamilyID); err != nil {
				return err
			}
			if err := s.repo.RevokeSession(ctx, tx, t.FamilyID); err != nil {
				return err
			}
			_ = s.auditAuthTx(ctx, tx, &t.UserID, &t.FamilyID, "auth.refresh_reuse", rbac.AuditFailure, "reuse_detected", ip)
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
		// Bind/verify the durable session for this family. Legacy
		// families (pre-Phase-11) are adopted with a fresh session row;
		// revoked, expired, or version-stale sessions fail closed.
		refreshExp := time.Now().Add(s.tokens.RefreshTTL())
		sv, sexp, srev, sessEpoch, curEpoch, epochFound, serr := s.repo.GetSessionForUpdate(ctx, tx, t.FamilyID)
		if serr != nil {
			if errors.Is(serr, database.ErrNotFound) {
				if err := s.repo.CreateSession(ctx, tx, t.FamilyID, u.ID, u.TokenVersion, refreshExp); err != nil {
					return err
				}
			} else {
				return serr
			}
		} else if srev != nil || sv != u.TokenVersion || time.Now().After(sexp) || !epochFound || sessEpoch != curEpoch {
			// Phase 20: pre-epoch (restored) sessions fail closed here too —
			// refresh cannot resurrect them into the new epoch.
			if err := s.repo.RevokeFamily(ctx, tx, t.FamilyID); err != nil {
				return err
			}
			invalid = true
			return nil
		}
		// Phase 15: informational assurance claims reflect the CURRENT
		// session row; rotation never upgrades assurance or resets
		// strong_auth_time (columns untouched here).
		var aal int
		var amr string
		var authT *time.Time
		_ = tx.QueryRow(ctx, `SELECT aal, amr, auth_time FROM auth_sessions WHERE id=$1`, t.FamilyID).Scan(&aal, &amr, &authT)
		if aal == 0 {
			aal = 1
		}
		if amr == "" {
			amr = "pwd"
		}
		at := time.Now()
		if authT != nil {
			at = *authT
		}
		access, exp, err := s.tokens.GenerateAccessTokenForSessionAssurance(u, t.FamilyID, u.TokenVersion, aal, amr, at)
		if err != nil {
			return err
		}
		newRaw, newHash, err := s.tokens.NewRefreshToken()
		if err != nil {
			return err
		}
		newID, err := s.repo.CreateRefreshToken(ctx, tx, u.ID, t.FamilyID, newHash,
			refreshExp, userAgent, ip)
		if err != nil {
			return err
		}
		if err := s.repo.RevokeRefreshToken(ctx, tx, t.ID, &newID); err != nil {
			return err
		}
		if err := s.repo.TouchSession(ctx, tx, t.FamilyID, refreshExp); err != nil {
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

// Logout revokes the family of the presented refresh token and its
// durable session, so outstanding access tokens die immediately (not at
// expiry). It is idempotent.
func (s *Service) Logout(ctx context.Context, rawRefresh string) error {
	hash := s.tokens.HashRefreshToken(rawRefresh)
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		t, err := s.repo.GetRefreshTokenForUpdate(ctx, tx, hash)
		if err != nil {
			return nil
		}
		if err := s.repo.RevokeFamily(ctx, tx, t.FamilyID); err != nil {
			return err
		}
		return s.repo.RevokeSession(ctx, tx, t.FamilyID)
	})
}

// VerifyEmail consumes an email-verification token.
func (s *Service) VerifyEmail(ctx context.Context, rawToken string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		userID, err := s.repo.ConsumeOneTimeToken(ctx, tx, PurposeEmailVerification, s.tokens.HashOneTimeToken(rawToken))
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
	raw, hash, err := s.tokens.NewOneTimeToken()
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
	raw, hash, err := s.tokens.NewOneTimeToken()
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
		userID, err := s.repo.ConsumeOneTimeToken(ctx, tx, PurposePasswordReset, s.tokens.HashOneTimeToken(rawToken))
		if err != nil {
			return ErrInvalidToken
		}
		if err := s.users.UpdatePassword(ctx, tx, userID, hash); err != nil {
			return err
		}
		if err := s.users.BumpTokenVersion(ctx, tx, userID); err != nil {
			return err
		}
		if err := s.repo.RevokeAllForUser(ctx, tx, userID); err != nil {
			return err
		}
		if err := s.repo.RevokeAllSessionsForUser(ctx, tx, userID); err != nil {
			return err
		}
		// Phase 16: password reset revokes all recognized devices.
		if s.devices != nil {
			if err := s.devices.RevokeAllDevicesTx(ctx, tx, userID); err != nil {
				return err
			}
		}
		return s.auditAuthTx(ctx, tx, &userID, nil, "auth.password_reset", rbac.AuditSuccess, "", "")
	})
}

// auditAuthTx appends a mandatory audit event inside tx (failure aborts).
func (s *Service) auditAuthTx(ctx context.Context, tx pgx.Tx, actor *uuid.UUID, session *uuid.UUID, action, outcome, reason, ip string) error {
	return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
		ActorID: actor, ActorType: "user", SessionID: session,
		Action: action, Outcome: outcome, ReasonCode: reason, IP: ip,
	})
}

// auditAuth records best-effort denial/failure evidence on a separate
// transaction so a rolled-back business tx cannot erase it. Failures are
// logged only (never leaked, never allow).
func (s *Service) auditAuth(ctx context.Context, actor *uuid.UUID, action, outcome, reason, ip string) {
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return s.auditAuthTx(ctx, tx, actor, nil, action, outcome, reason, ip)
	})
	if err != nil && s.log != nil {
		s.log.Error("auth_audit_write_failed", "action", action, "error", err)
	}
}

// ParseAccessToken implements middleware.TokenParser.
func (s *Service) ParseAccessToken(token string) (middleware.Principal, error) {
	return s.tokens.ParseAccessToken(token)
}

// String renders a token pair without secrets (for logs).
func (p *TokenPair) String() string {
	return fmt.Sprintf("token pair for user %s", p.User.ID)
}
