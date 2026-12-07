// Package middleware contains cross-cutting HTTP concerns: authentication,
// authorization, CORS, rate limiting, request logging and idempotency.
package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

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
	UserID uuid.UUID
	Role   string
	JTI    string
}

// TokenParser verifies a bearer access token and returns its principal.
type TokenParser interface {
	ParseAccessToken(token string) (Principal, error)
}

// ErrUnauthenticated is returned by parsers for invalid tokens.
var ErrUnauthenticated = errors.New("unauthenticated")

// Authenticate rejects requests without a valid bearer token.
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

// WithPrincipal stores a principal in a context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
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

// RequireRole enforces role-based authorization for admin-only resources.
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
