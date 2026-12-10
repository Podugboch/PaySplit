package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Claims are the access-token JWT claims.
type Claims struct {
	Role         string `json:"role"`
	Type         string `json:"typ"`
	SessionID    string `json:"sid,omitempty"`
	TokenVersion int64  `json:"tv,omitempty"`
	// Informational assurance (Phase 15): NEVER trusted for sensitive
	// authorization — the durable session row is authoritative.
	AAL      int    `json:"aal,omitempty"`
	AMR      string `json:"amr,omitempty"`
	AuthTime int64  `json:"auth_time,omitempty"`
	jwt.RegisteredClaims
}

// TokenManager issues and verifies access tokens and opaque refresh tokens.
type TokenManager struct {
	secret        []byte
	issuer        string
	audience      string
	accessTTL     time.Duration
	refreshTTL    time.Duration
	refreshPepper []byte
	now           func() time.Time
}

// NewTokenManager builds a token manager. refreshPepper should be a server-side
// secret so leaked database hashes cannot be replayed.
func NewTokenManager(secret, refreshPepper, issuer, audience string, accessTTL, refreshTTL time.Duration) *TokenManager {
	return &TokenManager{
		secret:        []byte(secret),
		issuer:        issuer,
		audience:      audience,
		accessTTL:     accessTTL,
		refreshTTL:    refreshTTL,
		refreshPepper: []byte(refreshPepper),
		now:           time.Now,
	}
}

// AccessTTL exposes the configured access token lifetime.
func (m *TokenManager) AccessTTL() time.Duration { return m.accessTTL }

// RefreshTTL exposes the configured refresh token lifetime.
func (m *TokenManager) RefreshTTL() time.Duration { return m.refreshTTL }

// GenerateAccessToken signs a short-lived HS256 access token for u.
// Sessionless legacy form (no sid): production authentication rejects
// sessionless tokens; this remains for unit-test/compat callers only.
func (m *TokenManager) GenerateAccessToken(u *user.User) (string, time.Time, error) {
	return m.GenerateAccessTokenForSession(u, uuid.Nil, u.TokenVersion)
}

// GenerateAccessTokenForSession signs an access token bound to a durable
// server-side session (session id == refresh-token family id) and to the
// account token version at issuance.
func (m *TokenManager) GenerateAccessTokenForSession(u *user.User, sessionID uuid.UUID, tokenVersion int64) (string, time.Time, error) {
	now := m.now()
	exp := now.Add(m.accessTTL)
	claims := Claims{
		Role:         u.Role,
		Type:         "access",
		SessionID:    sessionID.String(),
		TokenVersion: tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.ID.String(),
			Issuer:    m.issuer,
			Audience:  jwt.ClaimStrings{m.audience},
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	if sessionID == uuid.Nil {
		claims.SessionID = ""
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(m.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access token: %w", err)
	}
	return signed, exp, nil
}

// GenerateAccessTokenForSessionAssurance is GenerateAccessTokenForSession
// with informational assurance claims (aal/amr/auth_time). The claims
// are hints for clients; authorization re-reads the session row.
func (m *TokenManager) GenerateAccessTokenForSessionAssurance(u *user.User, sessionID uuid.UUID, tokenVersion int64, aal int, amr string, authTime time.Time) (string, time.Time, error) {
	now := m.now()
	exp := now.Add(m.accessTTL)
	claims := Claims{
		Role: u.Role, Type: "access", SessionID: sessionID.String(), TokenVersion: tokenVersion,
		AAL: aal, AMR: amr, AuthTime: authTime.Unix(),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: u.ID.String(), Issuer: m.issuer, Audience: jwt.ClaimStrings{m.audience},
			ID: uuid.NewString(), IssuedAt: jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	if sessionID == uuid.Nil {
		claims.SessionID = ""
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(m.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access token: %w", err)
	}
	return signed, exp, nil
}

// ParseAccessToken validates signature, issuer, audience, expiry and type and
// returns the authenticated principal.
func (m *TokenManager) ParseAccessToken(raw string) (middleware.Principal, error) {
	claims := &Claims{}
	tok, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("unexpected signing method %q", t.Method.Alg())
		}
		return m.secret, nil
	},
		jwt.WithIssuer(m.issuer),
		jwt.WithAudience(m.audience),
		jwt.WithExpirationRequired(),
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil || !tok.Valid || claims.Type != "access" {
		return middleware.Principal{}, middleware.ErrUnauthenticated
	}
	id, err := uuid.Parse(claims.Subject)
	if err != nil {
		return middleware.Principal{}, middleware.ErrUnauthenticated
	}
	var sid uuid.UUID
	if claims.SessionID != "" {
		sid, err = uuid.Parse(claims.SessionID)
		if err != nil {
			return middleware.Principal{}, middleware.ErrUnauthenticated
		}
	}
	return middleware.Principal{UserID: id, Role: claims.Role, JTI: claims.ID, SessionID: sid, TokenVersion: claims.TokenVersion, AssuranceLevel: claims.AAL, AMR: claims.AMR}, nil
}

// NewRefreshToken creates a cryptographically random opaque refresh token and
// its peppered SHA-256 hash (the only value stored in the database).
func (m *TokenManager) NewRefreshToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate refresh token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, m.HashRefreshToken(raw), nil
}

// HashRefreshToken hashes an opaque refresh token for storage/lookup.
func (m *TokenManager) HashRefreshToken(raw string) string {
	h := sha256.Sum256(append(append([]byte{}, m.refreshPepper...), []byte(raw)...))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// NewOneTimeToken creates a random single-use token (email verification or
// password reset) and its hash. Legacy unpeppered form kept for compat
// tests; production issuance must use TokenManager.NewOneTimeToken.
func NewOneTimeToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate one-time token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	return raw, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// HashOneTimeToken hashes a one-time token for lookup (legacy form).
func HashOneTimeToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// NewOneTimeToken creates a random token and its PEPPERED hash for storage.
// The pepper is domain-separated from refresh-token hashing, so a leaked
// one-time-token table cannot be replayed even with the database alone.
func (m *TokenManager) NewOneTimeToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate one-time token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, m.HashOneTimeToken(raw), nil
}

// HashOneTimeToken returns the peppered storage hash of a one-time token.
func (m *TokenManager) HashOneTimeToken(raw string) string {
	h := hmac.New(sha256.New, m.oneTimePepper())
	h.Write([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// ThrottleKey derives the per-account login-throttle identifier for an
// email address: HMAC-SHA256 under a domain-separated key derived from
// the refresh pepper. Unlike bare SHA-256(email), leaked throttle rows
// cannot be dictionary-attacked against predictable addresses without
// the server pepper, and raw addresses are never stored.
func (m *TokenManager) ThrottleKey(email string) string {
	h := hmac.New(sha256.New, m.throttlePepper())
	h.Write([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(h.Sum(nil))
}

func (m *TokenManager) throttlePepper() []byte {
	h := hmac.New(sha256.New, m.refreshPepper)
	h.Write([]byte("paysplit-login-throttle-v1"))
	return h.Sum(nil)
}

func (m *TokenManager) oneTimePepper() []byte {
	h := hmac.New(sha256.New, m.refreshPepper)
	h.Write([]byte("paysplit-one-time-token-v1"))
	return h.Sum(nil)
}
