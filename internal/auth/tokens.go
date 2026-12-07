package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Claims are the access-token JWT claims.
type Claims struct {
	Role string `json:"role"`
	Type string `json:"typ"`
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
func (m *TokenManager) GenerateAccessToken(u *user.User) (string, time.Time, error) {
	now := m.now()
	exp := now.Add(m.accessTTL)
	claims := Claims{
		Role: u.Role,
		Type: "access",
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
	return middleware.Principal{UserID: id, Role: claims.Role, JTI: claims.ID}, nil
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
// password reset) and its hash.
func NewOneTimeToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate one-time token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	return raw, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// HashOneTimeToken hashes a one-time token for lookup.
func HashOneTimeToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
