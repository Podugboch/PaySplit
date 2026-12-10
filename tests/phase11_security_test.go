package tests

import (
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/auth"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/notification"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (h *harness) registerAndLoginTokens(t *testing.T, email string) (string, string) {
	t.Helper()
	h.register(email)
	return h.login(email)
}

func (h *harness) throttleKey(email string) string {
	tm := auth.NewTokenManager(h.cfg.JWTSecret, h.cfg.RefreshPepper, h.cfg.JWTIssuer, h.cfg.JWTAudience, h.cfg.AccessTTL, h.cfg.RefreshTTL)
	return tm.ThrottleKey(email)
}

// Phase 11 (Security 2.0): durable session revocation, login throttling,
// one-time-token hardening. All data is synthetic; providers are fakes;
// the database is the isolated embedded PostgreSQL harness.

func (h *harness) phase11UserID(t *testing.T, email string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM users WHERE email = $1`, email).Scan(&id); err != nil {
		t.Fatalf("load user: %v", err)
	}
	return id
}

func TestPhase11LogoutRevokesAccessImmediately(t *testing.T) {
	h := newHarness(t)
	access, refresh := h.registerAndLoginTokens(t, "phase11-logout@example.com")
	h.expect("GET", "/v1/users/me", nil, access, http.StatusOK)

	h.expect("POST", "/v1/auth/logout", map[string]any{"refresh_token": refresh}, "", http.StatusNoContent)

	// Access token dies at logout (not at expiry); refresh is dead too.
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh}, "", http.StatusBadRequest)
}

func TestPhase11PasswordResetRevokesAccess(t *testing.T) {
	h := newHarness(t)
	email := "phase11-reset@example.com"
	access, _ := h.registerAndLoginTokens(t, email)
	h.expect("GET", "/v1/users/me", nil, access, http.StatusOK)

	h.expect("POST", "/v1/auth/forgot-password", map[string]any{"email": email}, "", http.StatusAccepted)
	tok := h.latestAuthToken("password_reset")
	h.expect("POST", "/v1/auth/reset-password", map[string]any{"token": tok, "password": "brand-new-password"}, "", http.StatusOK)

	// Old access token (and old password) are dead immediately.
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": "brand-new-password"}, "", http.StatusOK)
}

func TestPhase11RefreshRotationKeepsSessionReuseKillsIt(t *testing.T) {
	h := newHarness(t)
	access1, refresh1 := h.registerAndLoginTokens(t, "phase11-rotate@example.com")

	resp := h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh1}, "", http.StatusOK)
	data := resp["data"].(map[string]any)
	access2, refresh2 := data["access_token"].(string), data["refresh_token"].(string)

	// Normal rotation: the session lives, both access tokens work.
	h.expect("GET", "/v1/users/me", nil, access1, http.StatusOK)
	h.expect("GET", "/v1/users/me", nil, access2, http.StatusOK)

	// Reuse of the rotated refresh token = theft: family + session die.
	h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh1}, "", http.StatusBadRequest)
	h.expect("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh2}, "", http.StatusBadRequest)
	h.expect("GET", "/v1/users/me", nil, access2, http.StatusUnauthorized)
}

func TestPhase11SuspensionAndDemotionTakeEffectImmediately(t *testing.T) {
	h := newHarness(t)
	email := "phase11-admin@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	// Promote before login so the token is issued with role=admin.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role = 'admin' WHERE id = $1`, uid); err != nil {
		t.Fatal(err)
	}
	access, _ := h.login(email)
	h.expect("GET", "/v1/admin/health", nil, access, http.StatusOK)

	// Demotion (direct-DB ops path): Phase 12's trigger bumps
	// token_version on ANY role change, so the pre-demotion token is
	// revoked outright (401) — stronger than the Phase 11 fresh-role 403.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role = 'user' WHERE id = $1`, uid); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/admin/health", nil, access, http.StatusUnauthorized)
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)

	// Suspension: every authenticated request is rejected immediately.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status = 'suspended' WHERE id = $1`, uid); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)
}

func TestPhase11OneTimeTokenSupersession(t *testing.T) {
	h := newHarness(t)
	email := "phase11-supersede@example.com"
	h.register(email)

	h.expect("POST", "/v1/auth/forgot-password", map[string]any{"email": email}, "", http.StatusAccepted)
	// First token (earliest row).
	var firstCT, recip1, subj1 string
	var firstID uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT token_ciphertext, recipient, subject, id FROM notifications WHERE type = 'password_reset' ORDER BY created_at ASC, id ASC LIMIT 1`).Scan(&firstCT, &recip1, &subj1, &firstID); err != nil {
		t.Fatalf("read first reset token: %v", err)
	}
	first, err := notification.DecryptTokenAny(h.cfg.RefreshPepper, firstID.String(), "password_reset", recip1, subj1, "token_ciphertext", firstCT)
	if err != nil {
		t.Fatal(err)
	}

	h.expect("POST", "/v1/auth/forgot-password", map[string]any{"email": email}, "", http.StatusAccepted)
	second := h.latestAuthToken("password_reset")
	if second == first {
		t.Fatal("expected a distinct replacement token")
	}

	// The superseded token is dead; its replacement works.
	h.expect("POST", "/v1/auth/reset-password", map[string]any{"token": first, "password": "replacement-pass-1"}, "", http.StatusBadRequest)
	h.expect("POST", "/v1/auth/reset-password", map[string]any{"token": second, "password": "replacement-pass-1"}, "", http.StatusOK)
}

func TestPhase11ConcurrentTokenConsumptionExactlyOnce(t *testing.T) {
	h := newHarness(t)
	email := "phase11-concurrent@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)

	tm := auth.NewTokenManager(h.cfg.JWTSecret, h.cfg.RefreshPepper, h.cfg.JWTIssuer, h.cfg.JWTAudience, h.cfg.AccessTTL, h.cfg.RefreshTTL)
	raw, hash, err := tm.NewOneTimeToken()
	if err != nil {
		t.Fatal(err)
	}
	repo := auth.NewRepository()
	if err := repo.CreateOneTimeToken(h.ctx, h.db.Pool, uid, auth.PurposePasswordReset, hash, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	const n = 8
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Consume inside a transaction, exactly as the service does:
			// the row lock is held until commit, so concurrent replays serialize.
			err := h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
				_, err := repo.ConsumeOneTimeToken(h.ctx, tx, auth.PurposePasswordReset, hash)
				return err
			})
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent consumption successes = %d, want exactly 1", successes)
	}
	_ = raw
}

func TestPhase11LoginThrottlingAndRecovery(t *testing.T) {
	h := newHarness(t)
	email := "phase11-throttle@example.com"
	h.register(email)

	// Enumeration resistance: unknown account and wrong password are indistinguishable.
	unknown := h.expect("POST", "/v1/auth/login", map[string]any{"email": "nobody@example.com", "password": "whatever-pass"}, "", http.StatusUnauthorized)
	wrong := h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": "wrong-password"}, "", http.StatusUnauthorized)
	if unknown["error"].(map[string]any)["code"] != wrong["error"].(map[string]any)["code"] {
		t.Fatalf("login oracle: unknown=%v wrong=%v", unknown["error"], wrong["error"])
	}

	// Drive the account into temporary lockout (8 failures incl. the one above).
	for i := 0; i < 7; i++ {
		h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": "wrong-password"}, "", http.StatusUnauthorized)
	}
	// Correct password is still refused while locked (generic error, no oracle).
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusUnauthorized)

	// Lock is time-boxed (never permanent): expire it in the store and login works.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE auth_login_attempts SET locked_until = now() - interval '1 second' WHERE email_hash = $1`,
		h.throttleKey(email)); err != nil {
		t.Fatal(err)
	}
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusOK)
}

func TestPhase11MultiInstanceValidatorConsistency(t *testing.T) {
	h := newHarness(t)
	email := "phase11-multi@example.com"
	access, refresh := h.registerAndLoginTokens(t, email)

	tm := auth.NewTokenManager(h.cfg.JWTSecret, h.cfg.RefreshPepper, h.cfg.JWTIssuer, h.cfg.JWTAudience, h.cfg.AccessTTL, h.cfg.RefreshTTL)
	p, err := tm.ParseAccessToken(access)
	if err != nil {
		t.Fatal(err)
	}
	v1 := auth.NewSessionValidator(h.db)
	v2 := auth.NewSessionValidator(h.db) // second "instance" over the same store
	if _, err := v1.ValidateSession(h.ctx, p); err != nil {
		t.Fatalf("v1 validate before logout: %v", err)
	}
	if _, err := v2.ValidateSession(h.ctx, p); err != nil {
		t.Fatalf("v2 validate before logout: %v", err)
	}

	// Revoke via the HTTP logout path, then both validators must reject.
	h.expect("POST", "/v1/auth/logout", map[string]any{"refresh_token": refresh}, "", http.StatusNoContent)
	for i, v := range []*auth.SessionValidator{v1, v2} {
		if _, err := v.ValidateSession(h.ctx, p); !errors.Is(err, middleware.ErrUnauthenticated) {
			t.Fatalf("validator %d after logout: err=%v, want unauthenticated", i+1, err)
		}
	}
}

func TestPhase11SuspendReactivateDoesNotResurrect(t *testing.T) {
	h := newHarness(t)
	access, _ := h.registerAndLoginTokens(t, "phase11-suspend@example.com")
	uid := h.phase11UserID(t, "phase11-suspend@example.com")
	urepo := user.NewRepository()

	if _, err := urepo.SetStatus(h.ctx, h.db.Pool, uid, "suspended"); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)

	// Reactivation must NOT resurrect the pre-suspension token: the
	// version bump stands, so the old token stays dead; fresh login works.
	if _, err := urepo.SetStatus(h.ctx, h.db.Pool, uid, "active"); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/login", map[string]any{"email": "phase11-suspend@example.com", "password": testPassword}, "", http.StatusOK)
}

func TestPhase11DemotePromoteDoesNotRegainOldToken(t *testing.T) {
	h := newHarness(t)
	email := "phase11-demote@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	urepo := user.NewRepository()
	if _, err := urepo.SetRole(h.ctx, h.db.Pool, uid, "admin"); err != nil {
		t.Fatal(err)
	}
	access, _ := h.login(email)
	h.expect("GET", "/v1/admin/health", nil, access, http.StatusOK)

	if _, err := urepo.SetRole(h.ctx, h.db.Pool, uid, "user"); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/admin/health", nil, access, http.StatusUnauthorized)

	if _, err := urepo.SetRole(h.ctx, h.db.Pool, uid, "admin"); err != nil {
		t.Fatal(err)
	}
	// Old privileged token must not regain authority after re-promotion.
	h.expect("GET", "/v1/admin/health", nil, access, http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusOK)
}

func TestPhase11LegacySessionlessTokenRejected(t *testing.T) {
	h := newHarness(t)
	email := "phase11-legacy@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	urepo := user.NewRepository()
	u, err := urepo.GetByID(h.ctx, h.db.Pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	tm := auth.NewTokenManager(h.cfg.JWTSecret, h.cfg.RefreshPepper, h.cfg.JWTIssuer, h.cfg.JWTAudience, h.cfg.AccessTTL, h.cfg.RefreshTTL)
	legacy, _, err := tm.GenerateAccessToken(u) // sessionless pre-Phase-11 shape
	if err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/users/me", nil, legacy, http.StatusUnauthorized)
}

func TestPhase11ConcurrentResetAndRefreshEndsConsistent(t *testing.T) {
	h := newHarness(t)
	email := "phase11-race@example.com"
	access, refresh := h.registerAndLoginTokens(t, email)

	h.expect("POST", "/v1/auth/forgot-password", map[string]any{"email": email}, "", http.StatusAccepted)
	resetTok := h.latestAuthToken("password_reset")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, _ = h.do("POST", "/v1/auth/reset-password", map[string]any{"token": resetTok, "password": "raced-new-password"}, "", nil)
	}()
	go func() {
		defer wg.Done()
		_, _, _ = h.do("POST", "/v1/auth/refresh", map[string]any{"refresh_token": refresh}, "", nil)
	}()
	wg.Wait()

	// Whichever won the race, the pre-reset credentials are dead:
	// old access rejected, old password rejected, new password works.
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusUnauthorized)
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": "raced-new-password"}, "", http.StatusOK)
}
