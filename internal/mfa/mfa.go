// Package mfa implements TOTP and WebAuthn/passkey second factors,
// recovery codes, session assurance levels, durable pre-authentication
// challenges for multi-stage login, and operation-bound step-up
// evidence (Security 2.0 Phase 15).
//
// Assurance model (internal, NOT a formal NIST claim):
//   - AAL1: password only.
//   - AAL2: password + a verified active MFA factor (TOTP, or a
//     WebAuthn assertion with user verification presented after the
//     password stage). A bare passkey assertion is never classified
//     AAL2 by this package on its own: WebAuthn ceremonies here are
//     always bound to an existing password stage (pre-auth challenge
//     or authenticated session), so passwordless passkey login is not
//     a supported path and cannot be silently classified as MFA.
//   - Recovery-code redemption yields a restricted AAL2 session
//     (strong_method='recovery'): it may use ordinary customer
//     functionality but must NOT satisfy step-up evidence for
//     approval/financial operations and must NOT satisfy the
//     privileged-session gate.
//
// Authoritative assurance lives in PostgreSQL (auth_sessions.aal /
// amr / auth_time / strong_auth_time / strong_method /
// assurance_policy_version). JWT claims, when present, are
// informational only. Refresh rotation never upgrades assurance and
// never resets strong_auth_time.
package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

var (
	ErrNoFactor        = errors.New("mfa: no active factor")
	ErrInvalidCode     = errors.New("mfa: invalid code")
	ErrReplay          = errors.New("mfa: code replay rejected")
	ErrChallenge       = errors.New("mfa: invalid or expired challenge")
	ErrAssurance       = errors.New("mfa: insufficient assurance")
	ErrFactorRevoked   = errors.New("mfa: factor revoked")
	ErrFactorNotActive = errors.New("mfa: factor not active")
	ErrLastFactor      = errors.New("mfa: cannot remove the last required factor")
	ErrEnrollExpired   = errors.New("mfa: enrollment expired")
)

const totpPurpose = "mfa_totp"
const recoveryCount = 10

// Policy constants (development defaults; see Phase 15 report §4).
const (
	PolicyVersion   = 1
	StepUpFreshness = 15 * time.Minute
	ChallengeTTL    = 5 * time.Minute
	PreauthTTL      = 5 * time.Minute
	EnrollmentTTL   = 10 * time.Minute
	TOTPPeriodSecs  = 30
	TOTPWindowSteps = 1
	RecoveryCodeLen = 20
)

// Assurance levels.
const (
	AAL1       = 1 // password only
	AAL2       = 2 // password + verified MFA factor
	MethodPWD  = "pwd"
	MethodTOTP = "totp"
	MethodWebA = "webauthn"
	MethodRec  = "recovery"
)

// Factor is the public (non-secret) view of an MFA factor.
type Factor struct {
	ID        uuid.UUID  `json:"id"`
	Kind      string     `json:"kind"`
	Label     string     `json:"label"`
	Status    string     `json:"status"` // pending|active|revoked|expired
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used_at,omitempty"`
}

// SessionAssurance is authoritative session assurance state.
type SessionAssurance struct {
	AAL            int
	AMR            string
	AuthTime       *time.Time
	StrongAuthTime *time.Time
	StrongMethod   string
	StrongFactorID *uuid.UUID
	PolicyVersion  int
	Revoked        bool
	TokenVersion   int64
}

// Binding describes an operation-bound step-up challenge.
type Binding struct {
	UserID          uuid.UUID
	SessionID       uuid.UUID
	TokenVersion    int64
	Purpose         string
	OperationType   string
	TargetID        string
	OperationDigest string
	IntentID        *uuid.UUID
	IntentHash      string
	RequiredAAL     int
	PolicyVersion   int
}

// EvidenceRequest is what an operation presents to consume evidence.
type EvidenceRequest struct {
	UserID          uuid.UUID
	SessionID       uuid.UUID
	TokenVersion    int64
	OperationType   string
	OperationDigest string
	IntentID        *uuid.UUID
	IntentHash      string
	RequiredAAL     int
	PolicyVersion   int
	AllowRecovery   bool
}

// Notifier is the outbox surface (notification.Service.NotifyDeduped).
type Notifier interface {
	NotifyDeduped(ctx context.Context, q database.Querier, userID *uuid.UUID, typ, recipient, subject, body, dedupeKey string) (uuid.UUID, bool, error)
}

// PrivilegedChecker reports whether a user holds privileged authority.
type PrivilegedChecker func(ctx context.Context, userID uuid.UUID) (bool, error)

// PasswordVerifier re-checks a password (enrollment re-entry).
type PasswordVerifier func(ctx context.Context, userID uuid.UUID, password string) (bool, error)

// Service implements MFA use-cases.
type Service struct {
	repo              *Repository
	cipher            *dataprotection.Cipher
	pepper            string
	now               func() time.Time
	passwordVerifier  PasswordVerifier
	privileged        PrivilegedChecker
	notifier          Notifier
	requirePrivileged bool
}

// NewService wires MFA. cipher may be nil only when no field encryption
// is configured (dev); TOTP enrollment/verification then fail closed.
func NewService(db *database.DB, cipher *dataprotection.Cipher, pepper string) *Service {
	return &Service{repo: NewRepository(db), cipher: cipher, pepper: pepper, now: time.Now}
}

// SetPasswordVerifier wires password re-entry for enrollment.
func (s *Service) SetPasswordVerifier(v PasswordVerifier) { s.passwordVerifier = v }

// SetPrivilegedChecker wires privileged-role detection.
func (s *Service) SetPrivilegedChecker(c PrivilegedChecker) { s.privileged = c }

// SetNotifier wires outbox notifications (nil disables; never bypasses MFA).
func (s *Service) SetNotifier(n Notifier) { s.notifier = n }

// SetRequirePrivileged records the MFA_REQUIRED_FOR_PRIVILEGED policy:
// privileged users without an active factor must enroll (login_enroll
// pre-auth flow) instead of receiving a password-only session.
func (s *Service) SetRequirePrivileged(b bool) { s.requirePrivileged = b }

// IsPrivileged reports privileged authority (false when unwired).
func (s *Service) IsPrivileged(ctx context.Context, userID uuid.UUID) (bool, error) {
	if s.privileged == nil {
		return false, nil
	}
	return s.privileged(ctx, userID)
}

// VerifyPassword re-checks the user's password (handler re-entry gate).
func (s *Service) VerifyPassword(ctx context.Context, userID uuid.UUID, password string) (bool, error) {
	if s.passwordVerifier == nil {
		return false, fmt.Errorf("mfa: password verifier not configured")
	}
	return s.passwordVerifier(ctx, userID, password)
}

func (s *Service) recoveryKey() []byte {
	h := hmac.New(sha256.New, []byte(s.pepper))
	h.Write([]byte("paysplit-mfa-recovery-v1"))
	return h.Sum(nil)
}

func (s *Service) recoveryHash(code string) string {
	h := hmac.New(sha256.New, s.recoveryKey())
	h.Write([]byte(normalizeCode(code)))
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeCode(code string) string {
	return strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(code)), "-", "")
}

func randomToken() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	return raw, hex.EncodeToString(sum[:]), nil
}

func (s *Service) auditTx(ctx context.Context, tx pgx.Tx, actor *uuid.UUID, session *uuid.UUID, action, outcome, reason string, meta map[string]any) error {
	return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
		ActorID: actor, ActorType: "user", SessionID: session,
		Action: action, Outcome: outcome, ReasonCode: reason, Metadata: meta,
	})
}

func (s *Service) notifyTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, typ, subject, body, dedupe string) {
	if s.notifier == nil {
		return
	}
	var email string
	_ = tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email)
	if email == "" {
		return
	}
	_, _, _ = s.notifier.NotifyDeduped(ctx, tx, &userID, typ, email, subject, body, dedupe)
}

// --- Login gate / pre-auth challenges ---

// LoginRequirement decides multi-stage login after a successful
// password check. Returns purpose ("login" | "login_enroll") and
// whether a pre-auth challenge is required instead of a session.
func (s *Service) LoginRequirement(ctx context.Context, userID uuid.UUID) (string, bool, error) {
	has, err := s.HasActiveFactor(ctx, userID)
	if err != nil {
		return "", false, err
	}
	if has {
		return "login", true, nil
	}
	if s.requirePrivileged {
		priv, err := s.IsPrivileged(ctx, userID)
		if err != nil {
			return "", false, err
		}
		if priv {
			return "login_enroll", true, nil
		}
	}
	return "", false, nil
}

// CreatePreauth issues a durable, single-use pre-auth challenge.
func (s *Service) CreatePreauth(ctx context.Context, userID uuid.UUID, purpose string) (string, error) {
	if purpose != "login" && purpose != "login_enroll" {
		return "", fmt.Errorf("mfa: bad preauth purpose")
	}
	raw, hash, err := randomToken()
	if err != nil {
		return "", err
	}
	exp := s.now().Add(PreauthTTL)
	if _, err := s.repo.db.Pool.Exec(ctx, `INSERT INTO preauth_challenges (user_id, purpose, challenge_hash, expires_at, policy_version)
		VALUES ($1,$2,$3,$4,$5)`, userID, purpose, hash, exp, PolicyVersion); err != nil {
		return "", database.MapError(err)
	}
	return raw, nil
}

// PreauthUser resolves a pre-auth challenge to its user+purpose
// without consuming it (enrollment-begin helper).
func (s *Service) PreauthUser(ctx context.Context, raw string) (uuid.UUID, string, error) {
	var userID uuid.UUID
	var purpose string
	var consumed *time.Time
	var expires time.Time
	err := s.repo.db.Pool.QueryRow(ctx, `SELECT user_id, purpose, consumed_at, expires_at FROM preauth_challenges WHERE challenge_hash=$1`, hashRaw(raw)).
		Scan(&userID, &purpose, &consumed, &expires)
	if err != nil {
		return uuid.Nil, "", database.MapError(err)
	}
	if consumed != nil || s.now().After(expires) {
		return uuid.Nil, "", ErrChallenge
	}
	return userID, purpose, nil
}

func hashRaw(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// --- TOTP enrollment lifecycle ---

// BeginTOTPEnrollment creates a PENDING factor with an encrypted
// secret and returns the provisioning URI (shown once to the
// authorized enrollment client; never logged or persisted plaintext).
// The factor cannot authenticate anything until verified+activated.
func (s *Service) BeginTOTPEnrollment(ctx context.Context, userID uuid.UUID, label string) (uuid.UUID, string, error) {
	if s.cipher == nil {
		return uuid.Nil, "", fmt.Errorf("mfa: field cipher required for TOTP enrollment")
	}
	if strings.TrimSpace(label) == "" {
		label = "TOTP"
	}
	secretBytes := make([]byte, 20)
	if _, err := rand.Read(secretBytes); err != nil {
		return uuid.Nil, "", err
	}
	secret := base32.StdEncoding.EncodeToString(secretBytes)
	factorID := uuid.New()
	// AAD binds ciphertext to user, factor, purpose and field:
	// record = "<user_id>:<factor_id>" so cross-user substitution fails.
	record := userID.String() + ":" + factorID.String()
	ct, err := s.cipher.Encrypt(totpPurpose, record, "secret", secret)
	if err != nil {
		return uuid.Nil, "", err
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "PaySplit",
		AccountName: label,
		Secret:      []byte(secret),
		Period:      TOTPPeriodSecs,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return uuid.Nil, "", err
	}
	exp := s.now().Add(EnrollmentTTL)
	err = s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO user_mfa_factors (id, user_id, kind, label, status, secret_cipher, pending_expires_at)
			VALUES ($1,$2,'totp',$3,'pending',$4,$5)`, factorID, userID, label, ct, exp); err != nil {
			return database.MapError(err)
		}
		if err := s.auditTx(ctx, tx, &userID, nil, "mfa.enrollment_initiated", rbac.AuditSuccess, "",
			map[string]any{"factor_kind": "totp"}); err != nil {
			return err
		}
		s.notifyTx(ctx, tx, userID, "mfa_enrollment_initiated", "Authentication enrollment started",
			"A new authentication factor enrollment was started on your account. If this was not you, secure your account now.",
			"mfa-enroll-init:"+factorID.String())
		return nil
	})
	if err != nil {
		return uuid.Nil, "", err
	}
	return factorID, key.URL(), nil
}

func (s *Service) replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, userID uuid.UUID) ([]string, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID); err != nil {
		return nil, database.MapError(err)
	}
	codes := make([]string, 0, recoveryCount)
	for i := 0; i < recoveryCount; i++ {
		b := make([]byte, 15)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		raw := base64.RawURLEncoding.EncodeToString(b) // 20 chars, 120-bit entropy
		code := raw[:5] + "-" + raw[5:10] + "-" + raw[10:15] + "-" + raw[15:20]
		if _, err := tx.Exec(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1,$2)`, userID, s.recoveryHash(code)); err != nil {
			return nil, database.MapError(err)
		}
		codes = append(codes, code)
	}
	return codes, nil
}

// verifyCodeTx locks the factor row and, on a fresh match, advances
// last_used_step in the same transaction (replay-safe across
// instances/restarts). requireStatus is the only acceptable status.
func (s *Service) verifyCodeTx(ctx context.Context, tx pgx.Tx, userID, factorID uuid.UUID, code string, at time.Time, requireStatus string) (int64, error) {
	if s.cipher == nil {
		return 0, fmt.Errorf("mfa: field cipher required")
	}
	var ct, status string
	var lastStep int64
	var pendingExp *time.Time
	err := tx.QueryRow(ctx, `SELECT secret_cipher, status, last_used_step, pending_expires_at
		FROM user_mfa_factors WHERE id = $1 AND user_id = $2 AND kind = 'totp' FOR UPDATE`,
		factorID, userID).Scan(&ct, &status, &lastStep, &pendingExp)
	if err != nil {
		return 0, database.MapError(err)
	}
	if status == "revoked" {
		return 0, ErrFactorRevoked
	}
	if status != requireStatus {
		return 0, ErrFactorNotActive
	}
	if requireStatus == "pending" && pendingExp != nil && s.now().After(*pendingExp) {
		_, _ = tx.Exec(ctx, `UPDATE user_mfa_factors SET status='expired' WHERE id=$1`, factorID)
		return 0, ErrEnrollExpired
	}
	record := userID.String() + ":" + factorID.String()
	secret, err := s.cipher.Decrypt(totpPurpose, record, "secret", ct)
	if err != nil {
		return 0, err
	}
	if at.IsZero() {
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&at); err != nil {
			return 0, database.MapError(err)
		}
	}
	clean := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	base := at.UTC().Truncate(TOTPPeriodSecs * time.Second)
	matchedStep := int64(-1)
	for d := int64(-TOTPWindowSteps); d <= TOTPWindowSteps; d++ {
		t := base.Add(time.Duration(d*TOTPPeriodSecs) * time.Second)
		want, gerr := totp.GenerateCode(secret, t)
		if gerr != nil {
			return 0, gerr
		}
		if subtleEq(want, clean) {
			matchedStep = t.Unix() / TOTPPeriodSecs
			break
		}
	}
	if matchedStep < 0 {
		return 0, ErrInvalidCode
	}
	if matchedStep <= lastStep {
		return 0, ErrReplay
	}
	if _, err := tx.Exec(ctx, `UPDATE user_mfa_factors SET last_used_step = $2, last_used_at = now() WHERE id = $1`, factorID, matchedStep); err != nil {
		return 0, database.MapError(err)
	}
	return matchedStep, nil
}

// ActivateTOTPEnrollment verifies the first code and activates a
// pending factor, generating recovery codes (returned once).
func (s *Service) ActivateTOTPEnrollment(ctx context.Context, userID, factorID uuid.UUID, code string, now time.Time) ([]string, error) {
	return s.activateTOTPEnrollment(ctx, userID, factorID, code, now, "")
}

// ActivateTOTPEnrollmentWithGrant is ActivateTOTPEnrollment plus
// consumption of a migrator-issued enrollment grant (required for
// privileged first-factor enrollment, R-45).
func (s *Service) ActivateTOTPEnrollmentWithGrant(ctx context.Context, userID, factorID uuid.UUID, code string, now time.Time, grantRaw string) ([]string, error) {
	return s.activateTOTPEnrollment(ctx, userID, factorID, code, now, grantRaw)
}

func (s *Service) activateTOTPEnrollment(ctx context.Context, userID, factorID uuid.UUID, code string, now time.Time, grantRaw string) ([]string, error) {
	admitted, err := s.admitAttempt(ctx, userID, bucketTOTP)
	if err != nil {
		return nil, err
	}
	if !admitted {
		return nil, ErrInvalidCode
	}
	var codes []string
	err = s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := s.verifyCodeTx(ctx, tx, userID, factorID, code, now, "pending"); err != nil {
			return err
		}
		if grantRaw != "" {
			if err := s.consumeEnrollmentGrantTx(ctx, tx, userID, grantRaw); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE user_mfa_factors SET status='active', verified_at=now(), pending_expires_at=NULL WHERE id=$1`, factorID); err != nil {
			return database.MapError(err)
		}
		c, err := s.replaceRecoveryCodes(ctx, tx, userID)
		if err != nil {
			return err
		}
		codes = c
		if err := s.auditTx(ctx, tx, &userID, nil, "mfa.enrollment_verified", rbac.AuditSuccess, "",
			map[string]any{"factor_kind": "totp"}); err != nil {
			return err
		}
		if err := s.auditTx(ctx, tx, &userID, nil, "mfa.factor_activated", rbac.AuditSuccess, "",
			map[string]any{"factor_kind": "totp"}); err != nil {
			return err
		}
		s.notifyTx(ctx, tx, userID, "mfa_factor_activated", "New authentication factor activated",
			"A new authentication factor was activated on your account. If this was not you, revoke your sessions immediately.",
			"mfa-activated:"+factorID.String())
		return nil
	})
	if err != nil {
		if isCodeFailure(err) {
			s.recordVerifyFailure(ctx, userID, bucketTOTP, MethodTOTP, err)
		}
		return nil, err
	}
	s.resetThrottle(ctx, userID, bucketTOTP)
	return codes, nil
}

// ActivateTOTPEnrollmentWithPreauth is the privileged bootstrap path:
// a login_enroll pre-auth challenge (issued only after a successful
// password check for a privileged account with no factor) enrolls and
// activates the first factor, then is consumed. Trust assumption
// (documented): password possession proved the first factor — the
// activation is audited + notified, and privileged role assignment
// procedures must pre-enroll under supervision where possible.
func (s *Service) ActivateTOTPEnrollmentWithPreauth(ctx context.Context, rawPreauth string, factorID uuid.UUID, code string, now time.Time) (uuid.UUID, time.Time, []string, error) {
	return s.activateWithPreauth(ctx, rawPreauth, factorID, code, now, "")
}

// ActivateTOTPEnrollmentWithPreauthAndGrant additionally consumes a
// migrator-issued enrollment grant in the same transaction (R-45):
// a privileged bootstrap activation without a valid grant fails.
func (s *Service) ActivateTOTPEnrollmentWithPreauthAndGrant(ctx context.Context, rawPreauth string, factorID uuid.UUID, code string, now time.Time, grantRaw string) (uuid.UUID, time.Time, []string, error) {
	return s.activateWithPreauth(ctx, rawPreauth, factorID, code, now, grantRaw)
}

func (s *Service) activateWithPreauth(ctx context.Context, rawPreauth string, factorID uuid.UUID, code string, now time.Time, grantRaw string) (uuid.UUID, time.Time, []string, error) {
	// Throttle pre-check needs the user before opening the tx.
	peekUser, _, perr := s.PreauthUser(ctx, rawPreauth)
	if perr == nil {
		if admitted, lerr := s.admitAttempt(ctx, peekUser, bucketTOTP); lerr == nil && !admitted {
			return uuid.Nil, time.Time{}, nil, ErrInvalidCode
		}
	}
	var userID uuid.UUID
	var authTime time.Time
	var codes []string
	err := s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var purpose string
		var created time.Time
		var consumed *time.Time
		var expires time.Time
		err := tx.QueryRow(ctx, `SELECT user_id, purpose, consumed_at, expires_at, created_at FROM preauth_challenges WHERE challenge_hash=$1 FOR UPDATE`, hashRaw(rawPreauth)).
			Scan(&userID, &purpose, &consumed, &expires, &created)
		if err != nil {
			return database.MapError(err)
		}
		if purpose != "login_enroll" || consumed != nil || s.now().After(expires) {
			return ErrChallenge
		}
		authTime = created
		if _, err := s.verifyCodeTx(ctx, tx, userID, factorID, code, now, "pending"); err != nil {
			return err
		}
		if grantRaw != "" {
			if err := s.consumeEnrollmentGrantTx(ctx, tx, userID, grantRaw); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE user_mfa_factors SET status='active', verified_at=now(), pending_expires_at=NULL WHERE id=$1`, factorID); err != nil {
			return database.MapError(err)
		}
		c, err := s.replaceRecoveryCodes(ctx, tx, userID)
		if err != nil {
			return err
		}
		codes = c
		if _, err := tx.Exec(ctx, `UPDATE preauth_challenges SET consumed_at=now() WHERE challenge_hash=$1`, hashRaw(rawPreauth)); err != nil {
			return database.MapError(err)
		}
		if err := s.auditTx(ctx, tx, &userID, nil, "mfa.factor_activated", rbac.AuditSuccess, "bootstrap_enroll",
			map[string]any{"factor_kind": "totp"}); err != nil {
			return err
		}
		if err := s.auditTx(ctx, tx, &userID, nil, "mfa.account_recovery_completed", rbac.AuditSuccess, "bootstrap_enroll",
			map[string]any{"factor_kind": "totp"}); err != nil {
			return err
		}
		s.notifyTx(ctx, tx, userID, "mfa_factor_activated", "New authentication factor activated",
			"A new authentication factor was activated on your account. If this was not you, revoke your sessions immediately.",
			"mfa-activated:"+factorID.String())
		s.notifyTx(ctx, tx, userID, "mfa_account_recovered", "Authentication recovery completed",
			"Your account authentication was recovered and a new factor enrolled. Review your recent activity.",
			"mfa-recovery-complete:"+factorID.String())
		return nil
	})
	if err != nil {
		if userID != uuid.Nil && isCodeFailure(err) {
			s.recordVerifyFailure(ctx, userID, bucketTOTP, MethodTOTP, err)
		}
		return userID, authTime, nil, err
	}
	if userID != uuid.Nil {
		s.resetThrottle(ctx, userID, bucketTOTP)
	}
	return userID, authTime, codes, nil
}

// VerifyTOTP verifies a code against an ACTIVE factor with durable
// replay protection (transactional last_used_step advancement) and
// durable per-account throttling (R-46).
func (s *Service) VerifyTOTP(ctx context.Context, userID uuid.UUID, factorID uuid.UUID, code string, now time.Time) error {
	admitted, err := s.admitAttempt(ctx, userID, bucketTOTP)
	if err != nil {
		return err
	}
	if !admitted {
		return ErrInvalidCode
	}
	err = s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := s.verifyCodeTx(ctx, tx, userID, factorID, code, now, "active")
		return err
	})
	if err != nil {
		if isCodeFailure(err) {
			s.recordVerifyFailure(ctx, userID, bucketTOTP, MethodTOTP, err)
		}
		return err
	}
	s.resetThrottle(ctx, userID, bucketTOTP)
	return nil
}

// CompleteLoginTOTP consumes a login pre-auth challenge after a valid
// TOTP code, in one transaction (pre-auth row locked first, then the
// factor). Returns the user and the password-stage time.
func (s *Service) CompleteLoginTOTP(ctx context.Context, rawPreauth string, factorID uuid.UUID, code string, now time.Time) (uuid.UUID, time.Time, error) {
	if peekUser, _, perr := s.PreauthUser(ctx, rawPreauth); perr == nil {
		if admitted, lerr := s.admitAttempt(ctx, peekUser, bucketTOTP); lerr == nil && !admitted {
			return uuid.Nil, time.Time{}, ErrInvalidCode
		}
	}
	var userID uuid.UUID
	var authTime time.Time
	err := s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var purpose string
		var consumed *time.Time
		var expires, created time.Time
		err := tx.QueryRow(ctx, `SELECT user_id, purpose, consumed_at, expires_at, created_at FROM preauth_challenges WHERE challenge_hash=$1 FOR UPDATE`, hashRaw(rawPreauth)).
			Scan(&userID, &purpose, &consumed, &expires, &created)
		if err != nil {
			return database.MapError(err)
		}
		if purpose != "login" || consumed != nil || s.now().After(expires) {
			return ErrChallenge
		}
		authTime = created
		if _, err := s.verifyCodeTx(ctx, tx, userID, factorID, code, now, "active"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE preauth_challenges SET consumed_at=now() WHERE challenge_hash=$1`, hashRaw(rawPreauth)); err != nil {
			return database.MapError(err)
		}
		return s.auditTx(ctx, tx, &userID, nil, "mfa.login_success", rbac.AuditSuccess, "", map[string]any{"method": "totp", "aal": AAL2})
	})
	if err != nil {
		if userID != uuid.Nil && isCodeFailure(err) {
			s.recordVerifyFailure(ctx, userID, bucketTOTP, MethodTOTP, err)
		}
		return userID, authTime, err
	}
	if userID != uuid.Nil {
		s.resetThrottle(ctx, userID, bucketTOTP)
	}
	return userID, authTime, nil
}

// CompleteLoginRecovery consumes a login pre-auth challenge with a
// recovery code. The resulting session is restricted (see package doc).
func (s *Service) CompleteLoginRecovery(ctx context.Context, rawPreauth, code string) (uuid.UUID, time.Time, error) {
	if peekUser, _, perr := s.PreauthUser(ctx, rawPreauth); perr == nil {
		if admitted, lerr := s.admitAttempt(ctx, peekUser, bucketRecovery); lerr == nil && !admitted {
			return uuid.Nil, time.Time{}, ErrInvalidCode
		}
	}
	var userID uuid.UUID
	var authTime time.Time
	err := s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var purpose string
		var consumed *time.Time
		var expires, created time.Time
		err := tx.QueryRow(ctx, `SELECT user_id, purpose, consumed_at, expires_at, created_at FROM preauth_challenges WHERE challenge_hash=$1 FOR UPDATE`, hashRaw(rawPreauth)).
			Scan(&userID, &purpose, &consumed, &expires, &created)
		if err != nil {
			return database.MapError(err)
		}
		if purpose != "login" || consumed != nil || s.now().After(expires) {
			return ErrChallenge
		}
		authTime = created
		if err := s.consumeRecoveryTx(ctx, tx, userID, code); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE preauth_challenges SET consumed_at=now() WHERE challenge_hash=$1`, hashRaw(rawPreauth)); err != nil {
			return database.MapError(err)
		}
		// Recovery login revokes all other sessions (compromise containment).
		if _, err := tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
			return database.MapError(err)
		}
		return s.auditTx(ctx, tx, &userID, nil, "mfa.recovery_redeemed", rbac.AuditSuccess, "", map[string]any{"method": "recovery", "restricted": true})
	})
	if err != nil {
		if userID != uuid.Nil && errors.Is(err, ErrInvalidCode) {
			s.recordVerifyFailure(ctx, userID, bucketRecovery, MethodRec, err)
		}
		return userID, authTime, err
	}
	if userID != uuid.Nil {
		s.resetThrottle(ctx, userID, bucketRecovery)
	}
	return userID, authTime, nil
}

func subtleEq(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// --- Recovery codes ---

// Throttle policy (R-46): durable per-account limits keyed by
// user+bucket, never by challenge — recreating a challenge cannot
// reset the counter. Mirrors the Phase 11 login throttle shape.
const (
	throttleWindow  = 5 * time.Minute
	throttleMaxFail = 5
	throttleLock    = 5 * time.Minute
	bucketTOTP      = "totp"
	bucketRecovery  = "recovery"
)

// admitAttempt atomically admits one verification attempt for the
// bucket under the attempt-row lock: at most throttleMaxFail attempts
// per window are admitted, regardless of concurrency (the row lock
// serializes admissions per account). An expired lock/window resets
// the budget. Returns admitted=false when the budget is exhausted or
// the account is locked (no increment, cooldown never extends).
func (s *Service) admitAttempt(ctx context.Context, userID uuid.UUID, bucket string) (bool, error) {
	admitted := false
	err := s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO mfa_attempts (user_id, bucket, failures, window_started_at, updated_at)
			VALUES ($1,$2,0,now(),now()) ON CONFLICT (user_id, bucket) DO NOTHING`, userID, bucket); err != nil {
			return database.MapError(err)
		}
		var failures int
		var windowStarted time.Time
		var lockedUntil *time.Time
		if err := tx.QueryRow(ctx, `SELECT failures, window_started_at, locked_until FROM mfa_attempts WHERE user_id=$1 AND bucket=$2 FOR UPDATE`, userID, bucket).
			Scan(&failures, &windowStarted, &lockedUntil); err != nil {
			return database.MapError(err)
		}
		now := time.Now()
		if lockedUntil != nil && now.Before(*lockedUntil) {
			return nil // locked: rejected, no increment, no extension
		}
		if lockedUntil != nil || now.Sub(windowStarted) > throttleWindow {
			// Cooldown/window expired: fresh budget.
			failures = 0
			windowStarted = now
			lockedUntil = nil
		}
		if failures >= throttleMaxFail {
			until := now.Add(throttleLock)
			if _, err := tx.Exec(ctx, `UPDATE mfa_attempts SET locked_until=$3, updated_at=$4 WHERE user_id=$1 AND bucket=$2`, userID, bucket, until, now); err != nil {
				return database.MapError(err)
			}
			return nil
		}
		failures++
		if _, err := tx.Exec(ctx, `UPDATE mfa_attempts SET failures=$3, window_started_at=$4, locked_until=NULL, updated_at=$5 WHERE user_id=$1 AND bucket=$2`, userID, bucket, failures, windowStarted, now); err != nil {
			return database.MapError(err)
		}
		admitted = true
		return nil
	})
	return admitted, err
}

// recordThrottleFailure sets the lock once the admitted-attempt budget
// is exhausted by failures (called after a failed verification).
func (s *Service) recordThrottleFailure(ctx context.Context, userID uuid.UUID, bucket string) {
	_, _ = s.repo.db.Pool.Exec(ctx, `UPDATE mfa_attempts SET locked_until = now() + $3::interval, updated_at = now()
		WHERE user_id=$1 AND bucket=$2 AND failures >= $4 AND (locked_until IS NULL OR locked_until <= now())`,
		userID, bucket, throttleLock, throttleMaxFail)
}

func (s *Service) resetThrottle(ctx context.Context, userID uuid.UUID, bucket string) {
	_, _ = s.repo.db.Pool.Exec(ctx, `DELETE FROM mfa_attempts WHERE user_id=$1 AND bucket=$2`, userID, bucket)
}

func isCodeFailure(err error) bool {
	return errors.Is(err, ErrInvalidCode) || errors.Is(err, ErrReplay) ||
		errors.Is(err, ErrFactorNotActive) || errors.Is(err, ErrFactorRevoked) ||
		errors.Is(err, ErrEnrollExpired)
}

// recordVerifyFailure persists bounded denial evidence in its own
// transaction (the verification tx rolls back on failure). Volume is
// bounded by the throttle: at most throttleMaxFail records per window
// per account before lockout short-circuits further recording.
func (s *Service) recordVerifyFailure(ctx context.Context, userID uuid.UUID, bucket, method string, verifyErr error) {
	action := "mfa.verify_failure"
	reason := "invalid_code"
	if errors.Is(verifyErr, ErrReplay) {
		action = "mfa.challenge_replay"
		reason = "replay"
	}
	uid := userID
	_ = s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return s.auditTx(ctx, tx, &uid, nil, action, rbac.AuditFailure, reason, map[string]any{"method": method})
	})
	s.recordThrottleFailure(ctx, userID, bucket)
}

// EnrollmentGrantRequired reports whether first-factor enrollment for
// this user must present a migrator-issued enrollment grant:
// privileged, mandatory-MFA policy on, and no active factor yet.
func (s *Service) EnrollmentGrantRequired(ctx context.Context, userID uuid.UUID) (bool, error) {
	if !s.requirePrivileged {
		return false, nil
	}
	has, err := s.HasActiveFactor(ctx, userID)
	if err != nil {
		return false, err
	}
	if has {
		return false, nil
	}
	return s.IsPrivileged(ctx, userID)
}

func grantTokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ValidateEnrollmentGrant checks a raw grant token (hash compared in
// DB via definer function; raw token never stored or logged).
func (s *Service) ValidateEnrollmentGrant(ctx context.Context, userID uuid.UUID, raw string) (bool, error) {
	if raw == "" {
		return false, nil
	}
	var ok bool
	err := s.repo.db.Pool.QueryRow(ctx, `SELECT mfa_enrollment_grant_valid($1,$2)`, grantTokenHash(raw), userID).Scan(&ok)
	return ok, database.MapError(err)
}

func (s *Service) consumeEnrollmentGrantTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, raw string) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT mfa_enrollment_grant_consume($1,$2)`, grantTokenHash(raw), userID).Scan(&ok); err != nil {
		return database.MapError(err)
	}
	if !ok {
		return ErrChallenge
	}
	return nil
}

func (s *Service) consumeRecoveryTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, code string) error {
	var active int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_mfa_factors WHERE user_id=$1 AND status='active'`, userID).Scan(&active); err != nil {
		return database.MapError(err)
	}
	if active == 0 {
		return ErrNoFactor
	}
	hash := s.recoveryHash(code)
	tag, err := tx.Exec(ctx, `UPDATE user_recovery_codes SET used_at = now()
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, hash)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrInvalidCode
	}
	return nil
}

// VerifyRecoveryCode atomically consumes a recovery code (single-use)
// for an authenticated session (step-up path rejects recovery for
// high-risk operations at the evidence layer).
func (s *Service) VerifyRecoveryCode(ctx context.Context, userID uuid.UUID, code string) error {
	admitted, err := s.admitAttempt(ctx, userID, bucketRecovery)
	if err != nil {
		return err
	}
	if !admitted {
		return ErrInvalidCode
	}
	err = s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.consumeRecoveryTx(ctx, tx, userID, code); err != nil {
			return err
		}
		return s.auditTx(ctx, tx, &userID, nil, "mfa.recovery_redeemed", rbac.AuditSuccess, "", map[string]any{"method": "recovery", "restricted": true})
	})
	if err != nil {
		if errors.Is(err, ErrInvalidCode) {
			s.recordVerifyFailure(ctx, userID, bucketRecovery, MethodRec, err)
		}
		return err
	}
	s.resetThrottle(ctx, userID, bucketRecovery)
	return nil
}

// RegenerateRecoveryCodes invalidates all unused codes and issues a
// new set (plaintext returned once). Callers must require fresh auth.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID uuid.UUID) ([]string, error) {
	var codes []string
	err := s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		c, err := s.replaceRecoveryCodes(ctx, tx, userID)
		if err != nil {
			return err
		}
		codes = c
		if err := s.auditTx(ctx, tx, &userID, nil, "mfa.recovery_generated", rbac.AuditSuccess, "", map[string]any{"count": recoveryCount}); err != nil {
			return err
		}
		s.notifyTx(ctx, tx, userID, "mfa_recovery_regenerated", "Recovery codes regenerated",
			"New recovery codes were generated for your account and previous codes no longer work.",
			"mfa-recovery:"+uuid.NewString())
		return nil
	})
	return codes, err
}

// HasActiveFactor reports whether the user has any active factor.
func (s *Service) HasActiveFactor(ctx context.Context, userID uuid.UUID) (bool, error) {
	var n int
	err := s.repo.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_mfa_factors WHERE user_id=$1 AND status='active'`, userID).Scan(&n)
	return n > 0, database.MapError(err)
}

// ListFactors returns the user's non-secret factor metadata.
func (s *Service) ListFactors(ctx context.Context, userID uuid.UUID) ([]Factor, error) {
	rows, err := s.repo.db.Pool.Query(ctx, `SELECT id, kind, label, status, created_at, last_used_at
		FROM user_mfa_factors WHERE user_id=$1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	var out []Factor
	for rows.Next() {
		var f Factor
		if err := rows.Scan(&f.ID, &f.Kind, &f.Label, &f.Status, &f.CreatedAt, &f.LastUsed); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, f)
	}
	if out == nil {
		out = []Factor{}
	}
	return out, database.MapError(rows.Err())
}

// RevokeFactor revokes a factor. isPrivileged must reflect the caller's
// current authority (computed before the tx): privileged users may not
// remove their last active factor (no silent downgrade). Sessions
// whose strong factor was this factor are downgraded to AAL1.
func (s *Service) RevokeFactor(ctx context.Context, userID, factorID uuid.UUID, isPrivileged bool) error {
	return s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM user_mfa_factors WHERE id=$1 AND user_id=$2 FOR UPDATE`, factorID, userID).Scan(&status)
		if err != nil {
			return database.MapError(err)
		}
		if status == "revoked" || status == "expired" || status == "suspended" {
			return nil
		}
		if isPrivileged && status == "active" {
			var n int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_mfa_factors WHERE user_id=$1 AND status='active' AND id<>$2`, userID, factorID).Scan(&n); err != nil {
				return database.MapError(err)
			}
			if n == 0 {
				return ErrLastFactor
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE user_mfa_factors SET status='revoked', revoked_at=now() WHERE id=$1`, factorID); err != nil {
			return database.MapError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE auth_sessions SET aal=1, amr='pwd', strong_auth_time=NULL, strong_method='', strong_factor_id=NULL, updated_at=now()
			WHERE user_id=$1 AND strong_factor_id=$2 AND revoked_at IS NULL`, userID, factorID); err != nil {
			return database.MapError(err)
		}
		if err := s.auditTx(ctx, tx, &userID, nil, "mfa.factor_revoked", rbac.AuditSuccess, "", map[string]any{}); err != nil {
			return err
		}
		s.notifyTx(ctx, tx, userID, "mfa_factor_revoked", "Authentication factor removed",
			"An authentication factor was removed from your account.", "mfa-revoked:"+factorID.String()+":"+uuid.NewString())
		return nil
	})
}

// --- Step-up challenges & evidence ---

func (b *Binding) defaults() {
	if b.RequiredAAL == 0 {
		b.RequiredAAL = AAL2
	}
	if b.PolicyVersion == 0 {
		b.PolicyVersion = PolicyVersion
	}
	if b.Purpose == "" {
		b.Purpose = b.OperationType
	}
}

// OperationDigest is the canonical, versioned digest binding a
// challenge to an exact operation. Callers supply it (for approvals it
// is the intent hash); the service never trusts client assurance flags.
func OperationDigest(parts ...string) string {
	var b strings.Builder
	field := func(s string) { fmt.Fprintf(&b, "%d:%s;", len(s), s) }
	field("paysplit-stepup-v1")
	for _, p := range parts {
		field(p)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// IssueChallenge creates a single-use operation-bound step-up challenge.
func (s *Service) IssueChallenge(ctx context.Context, b Binding) (string, error) {
	b.defaults()
	if b.UserID == uuid.Nil || b.SessionID == uuid.Nil || b.OperationDigest == "" {
		return "", fmt.Errorf("mfa: challenge binding incomplete")
	}
	raw, hash, err := randomToken()
	if err != nil {
		return "", err
	}
	exp := s.now().Add(ChallengeTTL)
	if _, err := s.repo.db.Pool.Exec(ctx, `INSERT INTO stepup_challenges
		(user_id, session_id, token_version, purpose, operation_type, target_id, operation_digest,
		 approval_intent_id, intent_hash, required_aal, policy_version, challenge_hash, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		b.UserID, b.SessionID, b.TokenVersion, b.Purpose, b.OperationType, b.TargetID, b.OperationDigest,
		b.IntentID, b.IntentHash, b.RequiredAAL, b.PolicyVersion, hash, exp); err != nil {
		return "", database.MapError(err)
	}
	return raw, nil
}

// CompleteRequest completes a step-up challenge with a TOTP code.
type CompleteRequest struct {
	UserID          uuid.UUID
	SessionID       uuid.UUID
	TokenVersion    int64
	Raw             string
	OperationType   string
	OperationDigest string
	IntentHash      string
	IntentID        *uuid.UUID
	FactorID        uuid.UUID
	Code            string
	Now             time.Time
}

// CompleteChallenge verifies the factor and completes the challenge
// (evidence becomes consumable by exactly the bound operation).
// Lock order: session row, then challenge row, then factor row — the
// same order used by evidence consumption (see report §18).
// A failed factor check does not burn the challenge; a succeeded one
// marks the challenge completed exactly once.
func (s *Service) CompleteChallenge(ctx context.Context, req CompleteRequest) error {
	admitted, lerr := s.admitAttempt(ctx, req.UserID, bucketTOTP)
	if lerr != nil {
		return lerr
	}
	if !admitted {
		return ErrInvalidCode
	}
	err := s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Lock + validate session first.
		var srevoked *time.Time
		var stv int64
		var sexp time.Time
		err := tx.QueryRow(ctx, `SELECT revoked_at, token_version, expires_at FROM auth_sessions WHERE id=$1 AND user_id=$2 FOR UPDATE`, req.SessionID, req.UserID).
			Scan(&srevoked, &stv, &sexp)
		if err != nil {
			return database.MapError(err)
		}
		if srevoked != nil || s.now().After(sexp) || (req.TokenVersion != 0 && stv != req.TokenVersion) {
			return ErrAssurance
		}
		var chalID uuid.UUID
		var completed *time.Time
		var expires time.Time
		var ctv int64
		var cpolicy int
		q := `SELECT id, completed_at, expires_at, token_version, policy_version FROM stepup_challenges
			WHERE challenge_hash=$1 AND user_id=$2 AND session_id=$3 AND operation_digest=$4 AND intent_hash=$5 AND consumed_at IS NULL`
		args := []any{hashRaw(req.Raw), req.UserID, req.SessionID, req.OperationDigest, req.IntentHash}
		if req.IntentID != nil {
			q += ` AND approval_intent_id=$6`
			args = append(args, *req.IntentID)
		}
		q += ` FOR UPDATE`
		err = tx.QueryRow(ctx, q, args...).
			Scan(&chalID, &completed, &expires, &ctv, &cpolicy)
		if err != nil {
			return ErrChallenge
		}
		if completed != nil || s.now().After(expires) || (req.TokenVersion != 0 && ctv != req.TokenVersion) || cpolicy != PolicyVersion {
			return ErrChallenge
		}
		if _, err := s.verifyCodeTx(ctx, tx, req.UserID, req.FactorID, req.Code, req.Now, "active"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE stepup_challenges SET completed_at=now(), consumed_at=now(), strong_method='totp', strong_factor_id=$2 WHERE id=$1`, chalID, req.FactorID); err != nil {
			return database.MapError(err)
		}
		if err := s.upgradeSessionTx(ctx, tx, req.SessionID, MethodTOTP, &req.FactorID); err != nil {
			return err
		}
		return s.auditTx(ctx, tx, &req.UserID, &req.SessionID, "mfa.stepup_success", rbac.AuditSuccess, "",
			map[string]any{"method": "totp", "operation_type": req.OperationType})
	})
	if err != nil {
		if isCodeFailure(err) {
			s.recordVerifyFailure(ctx, req.UserID, bucketTOTP, MethodTOTP, err)
		}
		return err
	}
	s.resetThrottle(ctx, req.UserID, bucketTOTP)
	return nil
}

func (s *Service) upgradeSessionTx(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID, method string, factorID *uuid.UUID) error {
	amr := "pwd," + method
	_, err := tx.Exec(ctx, `UPDATE auth_sessions
		SET aal = 2, amr = $2, strong_auth_time = now(), strong_method = $3, strong_factor_id = $4,
		    assurance_policy_version = $5, updated_at = now()
		WHERE id = $1 AND revoked_at IS NULL`, sessionID, amr, method, factorID, PolicyVersion)
	return database.MapError(err)
}

// UpgradeAssurance records strong auth on a session (authenticated
// verify paths: TOTP login step-up, WebAuthn completion).
func (s *Service) UpgradeAssurance(ctx context.Context, sessionID uuid.UUID, method string, factorID *uuid.UUID) error {
	return s.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return s.upgradeSessionTx(ctx, tx, sessionID, method, factorID)
	})
}

// SessionAssurance loads authoritative assurance for a session.
func (s *Service) SessionAssurance(ctx context.Context, sessionID uuid.UUID) (SessionAssurance, error) {
	var a SessionAssurance
	err := s.repo.db.Pool.QueryRow(ctx, `SELECT aal, amr, auth_time, strong_auth_time, strong_method, strong_factor_id,
		assurance_policy_version, revoked_at IS NOT NULL, token_version
		FROM auth_sessions WHERE id = $1`, sessionID).
		Scan(&a.AAL, &a.AMR, &a.AuthTime, &a.StrongAuthTime, &a.StrongMethod, &a.StrongFactorID, &a.PolicyVersion, &a.Revoked, &a.TokenVersion)
	return a, database.MapError(err)
}

func strongFresh(a SessionAssurance, maxAge time.Duration, allowRecovery bool, now time.Time) bool {
	if a.Revoked || a.AAL < AAL2 || a.StrongAuthTime == nil || a.PolicyVersion != PolicyVersion {
		return false
	}
	if !allowRecovery && a.StrongMethod == MethodRec {
		return false
	}
	return now.Sub(*a.StrongAuthTime) <= maxAge
}

// AssuranceFresh reports whether the session currently satisfies AAL2
// freshness. Missing/unknown state denies.
func (s *Service) AssuranceFresh(ctx context.Context, sessionID uuid.UUID, maxAge time.Duration, allowRecovery bool) (bool, error) {
	a, err := s.SessionAssurance(ctx, sessionID)
	if err != nil {
		return false, err
	}
	return strongFresh(a, maxAge, allowRecovery, s.now()), nil
}

// StrongFreshInTx locks the session row and revalidates freshness
// inside the caller's transaction (authorization concurrency §18).
func (s *Service) StrongFreshInTx(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID, maxAge time.Duration, allowRecovery bool) error {
	var a SessionAssurance
	var revoked *time.Time
	err := tx.QueryRow(ctx, `SELECT aal, amr, auth_time, strong_auth_time, strong_method, strong_factor_id,
		assurance_policy_version, token_version FROM auth_sessions WHERE id=$1 FOR UPDATE`, sessionID).
		Scan(&a.AAL, &a.AMR, &a.AuthTime, &a.StrongAuthTime, &a.StrongMethod, &a.StrongFactorID, &a.PolicyVersion, &a.TokenVersion)
	if err != nil {
		return database.MapError(err)
	}
	_ = revoked
	a.Revoked = false
	// token_version consistency with users row is enforced by session
	// validation middleware; here compare against caller expectation
	// via the evidence path. Freshness + policy here:
	if !strongFresh(a, maxAge, allowRecovery, s.now()) {
		return ErrAssurance
	}
	return nil
}

// ConsumeEvidenceInTx atomically consumes operation-bound step-up
// evidence inside the sensitive operation's transaction. Lock order:
// session row (FOR UPDATE), then the evidence row. Evidence is
// marked consumed only when every check passes at the authorization
// point; validation failures before that point do not burn it.
func (s *Service) ConsumeEvidenceInTx(ctx context.Context, tx pgx.Tx, req EvidenceRequest) error {
	if req.RequiredAAL == 0 {
		req.RequiredAAL = AAL2
	}
	if req.PolicyVersion == 0 {
		req.PolicyVersion = PolicyVersion
	}
	// Lock session first (consistent global ordering).
	var a SessionAssurance
	var revoked *time.Time
	err := tx.QueryRow(ctx, `SELECT aal, amr, auth_time, strong_auth_time, strong_method, strong_factor_id,
		assurance_policy_version, token_version, revoked_at FROM auth_sessions WHERE id=$1 AND user_id=$2 FOR UPDATE`,
		req.SessionID, req.UserID).
		Scan(&a.AAL, &a.AMR, &a.AuthTime, &a.StrongAuthTime, &a.StrongMethod, &a.StrongFactorID, &a.PolicyVersion, &a.TokenVersion, &revoked)
	if err != nil {
		return ErrAssurance
	}
	if revoked != nil {
		return ErrAssurance
	}
	if req.TokenVersion != 0 && a.TokenVersion != req.TokenVersion {
		return ErrAssurance
	}
	// Token-version changes at the account level (password reset,
	// compromise response) invalidate evidence even if the session row
	// itself has not been touched yet.
	var userTV int64
	if err := tx.QueryRow(ctx, `SELECT token_version FROM users WHERE id=$1`, req.UserID).Scan(&userTV); err != nil {
		return ErrAssurance
	}
	if userTV != a.TokenVersion {
		return ErrAssurance
	}
	if !strongFresh(a, StepUpFreshness, req.AllowRecovery, s.now()) {
		return ErrAssurance
	}
	if a.PolicyVersion != req.PolicyVersion {
		return ErrAssurance
	}
	// The strong factor must still be active (revocation downgrades
	// sessions at revoke time; this is defense in depth).
	if a.StrongFactorID != nil {
		var fstatus string
		ferr := tx.QueryRow(ctx, `SELECT status FROM user_mfa_factors WHERE id=$1 AND user_id=$2`, *a.StrongFactorID, req.UserID).Scan(&fstatus)
		if ferr != nil || fstatus != "active" {
			if a.StrongMethod != MethodRec {
				return ErrFactorRevoked
			}
		}
	}
	var chalID uuid.UUID
	var completed time.Time
	q := `SELECT id, completed_at FROM stepup_challenges
		WHERE user_id=$1 AND session_id=$2 AND operation_digest=$3 AND intent_hash=$4
		  AND completed_at IS NOT NULL AND evidence_consumed_at IS NULL
		  AND policy_version=$5 AND required_aal <= $6`
	args := []any{req.UserID, req.SessionID, req.OperationDigest, req.IntentHash, req.PolicyVersion, req.RequiredAAL}
	if req.OperationType != "" {
		q += ` AND operation_type=$7`
		args = append(args, req.OperationType)
	}
	if req.IntentID != nil {
		q += ` AND approval_intent_id=$8`
		args = append(args, *req.IntentID)
	}
	q += ` ORDER BY completed_at DESC LIMIT 1 FOR UPDATE`
	err = tx.QueryRow(ctx, q, args...).Scan(&chalID, &completed)
	if err != nil {
		return ErrChallenge
	}
	if s.now().Sub(completed) > StepUpFreshness {
		return ErrChallenge
	}
	if _, err := tx.Exec(ctx, `UPDATE stepup_challenges SET evidence_consumed_at=now() WHERE id=$1 AND evidence_consumed_at IS NULL`, chalID); err != nil {
		return database.MapError(err)
	}
	return s.auditTx(ctx, tx, &req.UserID, &req.SessionID, "mfa.stepup_consumed", rbac.AuditSuccess, "",
		map[string]any{"method": a.StrongMethod, "operation_type": req.OperationType})
}
