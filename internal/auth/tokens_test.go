package auth

import (
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
)

func testUser() *user.User {
	return &user.User{ID: uuid.New(), Email: "a@example.com", Role: "user"}
}

func TestAccessTokenRoundTrip(t *testing.T) {
	m := NewTokenManager("01234567890123456789012345678901", "pepper", "paysplit", "paysplit-api",
		15*time.Minute, time.Hour)
	u := testUser()
	raw, exp, err := m.GenerateAccessToken(u)
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(exp) > 16*time.Minute {
		t.Fatal("unexpected expiry")
	}
	p, err := m.ParseAccessToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserID != u.ID || p.Role != "user" || p.JTI == "" {
		t.Fatalf("unexpected principal: %+v", p)
	}
}

func TestAccessTokenRejectsWrongAudienceAndExpiry(t *testing.T) {
	m := NewTokenManager("01234567890123456789012345678901", "pepper", "paysplit", "paysplit-api",
		15*time.Minute, time.Hour)
	raw, _, _ := m.GenerateAccessToken(testUser())

	other := NewTokenManager("01234567890123456789012345678901", "pepper", "paysplit", "different-audience",
		15*time.Minute, time.Hour)
	if _, err := other.ParseAccessToken(raw); err == nil {
		t.Fatal("audience mismatch accepted")
	}

	m.now = func() time.Time { return time.Now().Add(-time.Hour) }
	expired, _, _ := m.GenerateAccessToken(testUser())
	m.now = time.Now
	if _, err := m.ParseAccessToken(expired); err == nil {
		t.Fatal("expired token accepted")
	}
	if _, err := m.ParseAccessToken("garbage"); err == nil {
		t.Fatal("garbage token accepted")
	}
}

func TestRefreshTokenHashing(t *testing.T) {
	m := NewTokenManager("01234567890123456789012345678901", "pepper", "paysplit", "paysplit-api",
		15*time.Minute, time.Hour)
	raw, hash, err := m.NewRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	if raw == hash {
		t.Fatal("refresh token must not be stored in plaintext")
	}
	if m.HashRefreshToken(raw) != hash {
		t.Fatal("hash is not deterministic")
	}
	other := NewTokenManager("01234567890123456789012345678901", "different-pepper", "paysplit", "paysplit-api",
		15*time.Minute, time.Hour)
	if other.HashRefreshToken(raw) == hash {
		t.Fatal("pepper is not applied")
	}
}

func TestOneTimeTokens(t *testing.T) {
	raw, hash, err := NewOneTimeToken()
	if err != nil {
		t.Fatal(err)
	}
	if raw == hash || HashOneTimeToken(raw) != hash {
		t.Fatal("one-time token hashing is wrong")
	}
}
