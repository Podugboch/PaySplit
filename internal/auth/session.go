package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
)

// SessionValidator is the durable, multi-instance session check used by
// AuthenticateWithSession (Phase 11). It fails closed: any store error
// is returned wrapped in ErrSessionUnavailable (→ 503), never as allow.
type SessionValidator struct {
	db         *database.DB
	repo       *Repository
	rbac       *rbac.Repository
	mfaSvc     AssuranceChecker
	mfaReqPriv bool
}

// AssuranceChecker is the MFA assurance surface the validator needs
// (implemented by internal/mfa.Service).
type AssuranceChecker interface {
	AssuranceFresh(ctx context.Context, sessionID uuid.UUID, maxAge time.Duration, allowRecovery bool) (bool, error)
}

// SetMFA wires privileged-session AAL2 enforcement (Phase 15).
func (v *SessionValidator) SetMFA(c AssuranceChecker, required bool) {
	v.mfaSvc = c
	v.mfaReqPriv = required
}

// PermissionChecker adapts RBAC resolution to the middleware interface.
type PermissionChecker struct {
	repo *rbac.Repository
	db   *database.DB
}

// PermissionsFor implements middleware.PermissionChecker.
func (c PermissionChecker) PermissionsFor(ctx context.Context, userID uuid.UUID) (map[string]bool, error) {
	if c.repo == nil || c.db == nil {
		return nil, fmt.Errorf("%w: rbac repository unavailable", middleware.ErrSessionUnavailable)
	}
	set, err := c.repo.PermissionsFor(ctx, c.db.Pool, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", middleware.ErrSessionUnavailable, err)
	}
	return set, nil
}

// NewSessionValidator wires the validator used by production routing.
func NewSessionValidator(db *database.DB) *SessionValidator {
	return &SessionValidator{db: db, repo: NewRepository(), rbac: rbac.NewRepository()}
}

// PermissionChecker returns the RBAC permission resolver for routing.
func (v *SessionValidator) PermissionChecker() middleware.PermissionChecker {
	return PermissionChecker{repo: v.rbac, db: v.db}
}

// ValidateSession implements middleware.SessionValidator.
func (v *SessionValidator) ValidateSession(ctx context.Context, p middleware.Principal) (middleware.Principal, error) {
	if p.SessionID == uuid.Nil {
		return middleware.Principal{}, middleware.ErrUnauthenticated
	}
	st, err := v.repo.GetSessionState(ctx, v.db.Pool, p.SessionID, p.UserID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return middleware.Principal{}, middleware.ErrUnauthenticated
		}
		return middleware.Principal{}, fmt.Errorf("%w: %v", middleware.ErrSessionUnavailable, err)
	}
	if st.Revoked || st.Expired || st.Status != "active" || st.TokenVersion != p.TokenVersion {
		return middleware.Principal{}, middleware.ErrUnauthenticated
	}
	// Phase 20 recovery epoch: a session minted in a previous recovery
	// epoch (e.g. restored from an older backup after promotion bumped the
	// epoch) can never authenticate again — fail closed. A missing
	// recovery_state row is a deployment/configuration error, surfaced as
	// unavailable rather than silently accepting the session.
	if !st.EpochStateFound {
		return middleware.Principal{}, fmt.Errorf("%w: recovery state missing", middleware.ErrSessionUnavailable)
	}
	if st.RecoveryEpoch != st.CurrentEpoch {
		return middleware.Principal{}, middleware.ErrUnauthenticated
	}
	fresh := p
	fresh.Role = st.Role
	fresh.TokenVersion = st.TokenVersion
	// Phase 15: privileged holders (explicit security_admin /
	// finance_ops assignments — NOT legacy-fallback permissions, which
	// every customer holds sightings of) must present an AAL2 session
	// backed by a non-recovery strong factor at the current policy
	// version. Assurance is read from the authoritative session row
	// (st), never from JWT claims. Legacy AAL1 sessions fail closed
	// here and must re-login through the MFA flow. Freshness for
	// *operations* (15m) is enforced separately at step-up consumption.
	if v.mfaReqPriv {
		priv, perr := v.rbac.HasPrivilegedRole(ctx, v.db.Pool, p.UserID)
		if perr != nil {
			return middleware.Principal{}, fmt.Errorf("%w: %v", middleware.ErrSessionUnavailable, perr)
		}
		if priv {
			if st.AAL < 2 || st.StrongMethod == "" || st.StrongMethod == "recovery" || st.StrongAuthTime == nil || st.AssurancePolicyVer != 1 {
				return middleware.Principal{}, middleware.ErrUnauthenticated
			}
		}
	}
	return fresh, nil
}

// Login throttle policy (Phase 11, ADR-002 style deterministic rules).
const (
	loginThrottleWindow     = 15 * time.Minute
	loginThrottleMaxFail    = 8
	loginThrottleLock       = 15 * time.Minute
	loginThrottleDelayBase  = 100 * time.Millisecond
	loginThrottleDelayMax   = 2 * time.Second
	loginThrottleDelayStart = 3 // failures before delays begin
)

// emailHash keys throttle rows without storing raw addresses. The
// concrete value is the TokenManager's domain-separated HMAC
// (ThrottleKey) — see tokens.go. This helper resolves via the service's
// token manager so the key material stays server-side.
func (s *Service) emailHash(email string) string {
	return s.tokens.ThrottleKey(email)
}

func loginDelay(failures int) time.Duration {
	if failures < loginThrottleDelayStart {
		return 0
	}
	d := loginThrottleDelayBase << (failures - loginThrottleDelayStart)
	if d > loginThrottleDelayMax || d <= 0 {
		return loginThrottleDelayMax
	}
	return d
}

// throttleLocked reports whether the account is in a temporary lockout.
// Attempts while locked do not extend it (RecordLoginFailure preserves
// an active lock), so locks always expire — no permanent lockout oracle.
func (s *Service) throttleLocked(ctx context.Context, email string) (bool, error) {
	t, err := s.repo.GetLoginThrottle(ctx, s.db.Pool, s.emailHash(email))
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return t.LockedUntil != nil && time.Now().Before(*t.LockedUntil), nil
}

func (s *Service) recordLoginFailure(ctx context.Context, email string) (int, error) {
	failures, _, err := s.repo.RecordLoginFailure(ctx, s.db.Pool, s.emailHash(email),
		time.Now(), loginThrottleWindow, loginThrottleMaxFail, loginThrottleLock)
	return failures, err
}

func (s *Service) applyLoginDelay(ctx context.Context, failures int) {
	d := loginDelay(failures)
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
