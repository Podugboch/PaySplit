// Package middleware contains cross-cutting HTTP concerns: authentication,
// authorization, CORS, rate limiting, request logging and idempotency.
package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/Podugboch/PaySplit/internal/authority"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/google/uuid"
)

type contextKey string

const (
	principalKey contextKey = "principal"
)

// Principal is the authenticated identity attached to a request. It is
// intentionally provider-agnostic so the middleware does not depend on the
// token implementation.
type Principal struct {
	UserID       uuid.UUID
	Role         string
	JTI          string
	SessionID    uuid.UUID
	TokenVersion int64
	// Informational assurance claims from the JWT (Phase 15). Sensitive
	// authorization must use authoritative DB session state, never these.
	AssuranceLevel int
	AMR            string
}

// SessionValidator re-checks authoritative session state for a parsed
// principal (Phase 11). It returns the principal to use downstream
// (fresh role/status from the store) or an error: ErrUnauthenticated
// for revoked/stale sessions, any other error for infrastructure
// failure (mapped to 503 — authorization fails closed).
type SessionValidator interface {
	ValidateSession(ctx context.Context, p Principal) (Principal, error)
}

// ErrSessionUnavailable marks infrastructure failure during session
// validation; authentication must fail closed with 503, never allow.
var ErrSessionUnavailable = errors.New("session_store_unavailable")

// TokenParser verifies a bearer access token and returns its principal.
type TokenParser interface {
	ParseAccessToken(token string) (Principal, error)
}

// ErrUnauthenticated is returned by parsers for invalid tokens.
var ErrUnauthenticated = errors.New("unauthenticated")

// Authenticate rejects requests without a valid bearer token.
//
// Deprecated for production use: stateless validation cannot revoke
// tokens. Production routing must use AuthenticateWithSession; this
// variant remains only for isolated tests/compat callers.
func Authenticate(parser TokenParser) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := bearerToken(r)
			if !ok {
				httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "A valid bearer token is required.")
				return
			}
			p, err := parser.ParseAccessToken(token)
			if err != nil {
				httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "A valid bearer token is required.")
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
		})
	}
}

// AuthenticateWithSession is Authenticate plus durable session
// validation: the token must carry a session id whose server-side row
// is live, the embedded token version must match the account's current
// version, and the account must be active. Legacy tokens without a
// session id are rejected (no silent bypass). Store errors fail closed
// with 503. Production wiring must use this variant.
func AuthenticateWithSession(parser TokenParser, validator SessionValidator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := bearerToken(r)
			if !ok {
				httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "A valid bearer token is required.")
				return
			}
			p, err := parser.ParseAccessToken(token)
			if err != nil {
				httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "A valid bearer token is required.")
				return
			}
			if validator == nil || p.SessionID == uuid.Nil {
				httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "A valid bearer token is required.")
				return
			}
			fresh, err := validator.ValidateSession(r.Context(), p)
			if err != nil {
				if errors.Is(err, ErrUnauthenticated) {
					httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "A valid bearer token is required.")
				} else {
					httpx.Error(w, http.StatusServiceUnavailable, "session_unavailable", "Authentication is temporarily unavailable.")
				}
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), fresh)))
		})
	}
}

// WithPrincipal stores a principal in a context and binds the
// Phase 18 API execution origin (composition-root only: called by
// auth middleware after token+session validation).
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	ctx = context.WithValue(ctx, principalKey, p)
	if p.UserID != uuid.Nil {
		ctx = authority.ContextWithAPIOrigin(ctx, p.UserID.String())
	}
	return ctx
}

// PrincipalFrom returns the authenticated principal, if any.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey).(Principal)
	return p, ok
}

// UserID returns the authenticated user id or uuid.Nil.
func UserID(ctx context.Context) uuid.UUID {
	p, _ := PrincipalFrom(ctx)
	return p.UserID
}

// PermissionChecker resolves a user's effective permission set
// (Phase 13 RBAC). Implementations must fail closed on store errors.
type PermissionChecker interface {
	PermissionsFor(ctx context.Context, userID uuid.UUID) (map[string]bool, error)
}

// RequirePermission enforces one named permission (resource:action),
// resolved fresh from the durable authorization store on every request
// (never from JWT claims). Store failure → 503 (fail closed); denial →
// generic 403. This replaces RequireRole on all protected routes.
func RequirePermission(checker PermissionChecker, permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "A valid bearer token is required.")
				return
			}
			set, err := checker.PermissionsFor(r.Context(), p.UserID)
			if err != nil {
				httpx.Error(w, http.StatusServiceUnavailable, "authorization_unavailable", "Authorization is temporarily unavailable.")
				return
			}
			if !set[permission] {
				httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPermissions(r.Context(), set)))
		})
	}
}

type permissionsKeyT struct{}

var permissionsKey permissionsKeyT

// WithPermissions stores the resolved permission set in the request context.
func WithPermissions(ctx context.Context, set map[string]bool) context.Context {
	return context.WithValue(ctx, permissionsKey, set)
}

// PermissionsFrom returns the resolved permission set, if authorization ran.
func PermissionsFrom(ctx context.Context) (map[string]bool, bool) {
	s, ok := ctx.Value(permissionsKey).(map[string]bool)
	return s, ok
}

// RequireRole enforces role-based authorization for admin-only resources.
//
// Deprecated (Phase 13): role-name equality is not authorization.
// Production routes must use RequirePermission; this remains only for
// legacy compat tests.
func RequireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok || p.Role != role {
				httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}
