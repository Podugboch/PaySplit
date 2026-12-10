package tests

import (
	"context"
	"database/sql"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/auth"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// Phase 11 acceptance (D): migration 00017 against synthetic
// pre-Phase-11 data on an isolated database — users migrate, only valid
// legacy refresh families adopt sessions, expired families cannot be
// resurrected, legacy-format one-time tokens are securely invalidated,
// financial rows are untouched, and rollback/re-up is clean.
func TestPhase11Migration00017LegacyAdoptionAndRollback(t *testing.T) {
	root := t.TempDir()
	port := freeTCPPort(t)
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(filepath.Join(root, "runtime")).
		DataPath(filepath.Join(root, "data")).
		CachePath(pgCacheDir(root)).
		Logger(nil)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		t.Fatalf("start pg: %v", err)
	}
	defer func() { _ = pg.Stop() }()
	ctx := context.Background()
	dsn := "postgres://postgres:postgres@127.0.0.1:" + itoa(port) + "/postgres?sslmode=disable"

	// Migrate to v16 only (subset FS without 00017).
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	subset := fstest.MapFS{}
	for _, e := range entries {
		if e.IsDir() || migrationVersionAbove(e.Name(), 16) {
			continue
		}
		data, err := fs.ReadFile(migrations.FS, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		subset[e.Name()] = &fstest.MapFile{Data: data}
	}
	if err := database.Migrate(ctx, dsn, subset); err != nil {
		t.Fatalf("migrate to v16: %v", err)
	}

	pool, err := database.Open(ctx, dsn, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	hasher := auth.DefaultPasswordHasher()
	pwHash, err := hasher.Hash("migration-test-password")
	if err != nil {
		t.Fatal(err)
	}
	tm := auth.NewTokenManager("jwt-secret-material-for-migration-test", "test-refresh-pepper",
		"paysplit", "paysplit-api", 15*time.Minute, time.Hour)

	var userID uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, first_name, last_name)
		VALUES ('legacy@example.com', $1, 'Legacy', 'User') RETURNING id`, pwHash).Scan(&userID); err != nil {
		t.Fatalf("seed legacy user: %v", err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance)
		VALUES ($1,'collection',424242,100), ($1,'savings',555,0)`, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	liveFamily, expiredFamily := uuid.New(), uuid.New()
	rawLive, liveHash, err := tm.NewRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	rawExpired, expiredHash, err := tm.NewRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO auth_refresh_tokens (user_id, family_id, token_hash, expires_at)
		VALUES ($1,$2,$3, now() + interval '1 hour'), ($1,$4,$5, now() - interval '1 hour')`,
		userID, liveFamily, liveHash, expiredFamily, expiredHash); err != nil {
		t.Fatalf("seed legacy refresh tokens: %v", err)
	}
	rawLegacyOTP, legacyOTPHash, err := auth.NewOneTimeToken() // legacy unpeppered format
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO auth_one_time_tokens (user_id, purpose, token_hash, expires_at)
		VALUES ($1,'email_verification',$2, now() + interval '1 hour')`, userID, legacyOTPHash); err != nil {
		t.Fatalf("seed legacy one-time token: %v", err)
	}

	// Upgrade to 17.
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to v17: %v", err)
	}
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("version=%d err=%v, want 31", v, err)
	}
	var avail int64
	if err := pool.Pool.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE user_id=$1 AND type='collection'`, userID).Scan(&avail); err != nil {
		t.Fatal(err)
	}
	if avail != 424242 {
		t.Fatalf("financial data changed by migration: available=%d, want 424242", avail)
	}
	var tv int64
	if err := pool.Pool.QueryRow(ctx, `SELECT token_version FROM users WHERE id=$1`, userID).Scan(&tv); err != nil || tv != 1 {
		t.Fatalf("token_version=%d err=%v, want default 1", tv, err)
	}

	// Build the real app on the upgraded DB (synthetic config, fake providers unreachable).
	appCfg := testConfig(dsn, "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1")
	appCfg.JWTSecret = "jwt-secret-material-for-migration-test"
	appCfg.RefreshPepper = "test-refresh-pepper"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.New(ctx, appCfg, log)
	if err != nil {
		t.Fatalf("build app on migrated db: %v", err)
	}
	defer a.Close()
	srv := httptest.NewServer(a.Router)
	defer srv.Close()
	do := func(method, path, token string, body string) int {
		var rdr io.Reader
		if body != "" {
			rdr = &bodyReader{body}
		}
		req, _ := http.NewRequest(method, srv.URL+path, rdr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// Legacy sessionless access token: rejected (no silent bypass).
	loadedUser, err := user.NewRepository().GetByID(ctx, pool.Pool, userID)
	if err != nil {
		t.Fatal(err)
	}
	legacyAccess, _, err := tm.GenerateAccessToken(loadedUser)
	if err != nil {
		t.Fatal(err)
	}
	if code := do("GET", "/v1/users/me", legacyAccess, ""); code != http.StatusUnauthorized {
		t.Fatalf("legacy sessionless access token: status %d, want 401", code)
	}

	// Expired legacy refresh family: cannot adopt a session — refresh fails, no session row.
	if code := do("POST", "/v1/auth/refresh", "", `{"refresh_token":"`+rawExpired+`"}`); code != http.StatusBadRequest {
		t.Fatalf("expired legacy refresh: status %d, want 400", code)
	}
	var sessions int
	if err := pool.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM auth_sessions WHERE id = $1`, expiredFamily).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("expired family adopted a session: count=%d err=%v", sessions, err)
	}

	// Valid legacy refresh family: adoption succeeds, new access token is session-bound and works.
	resp := doRefresh(t, srv.URL, rawLive)
	if resp != http.StatusOK {
		t.Fatalf("valid legacy refresh adoption: status %d, want 200", resp)
	}
	if err := pool.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM auth_sessions WHERE id = $1`, liveFamily).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatalf("adopted sessions=%d err=%v, want 1", sessions, err)
	}

	// Legacy-format one-time token: securely invalidated by the peppered scheme.
	if code := do("POST", "/v1/auth/verify-email", "", `{"token":"`+rawLegacyOTP+`"}`); code != http.StatusBadRequest {
		t.Fatalf("legacy one-time token: status %d, want 400 (invalidated)", code)
	}

	// Rollback to 16 and re-up: versions transition cleanly, data intact.
	sqldb, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer sqldb.Close()
	goose.SetBaseFS(migrations.FS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqldb, ".", 16); err != nil {
		t.Fatalf("down to 16: %v", err)
	}
	if err := pool.Pool.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE user_id=$1 AND type='collection'`, userID).Scan(&avail); err != nil || avail != 424242 {
		t.Fatalf("after rollback available=%d err=%v, want 424242", avail, err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate to 17: %v", err)
	}
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("after re-up version=%d err=%v, want 31", v, err)
	}
}

type bodyReader struct{ s string }

func (b *bodyReader) Read(p []byte) (int, error) {
	if len(b.s) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.s)
	b.s = b.s[n:]
	return n, nil
}

func doRefresh(t *testing.T, base, refresh string) int {
	t.Helper()
	resp, err := http.Post(base+"/v1/auth/refresh", "application/json",
		&bodyReader{`{"refresh_token":"` + refresh + `"}`})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}
