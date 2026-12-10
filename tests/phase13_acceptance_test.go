package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
)

func p13pct(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(p*float64(len(sorted)-1))]
}

// Retained benchmark (acceptance §L): reproducible via
//
//	go test ./tests/ -run TestPhase13Benchmark -v
//
// Measures permission resolution, admin vs customer latency, audit append
// throughput, chain verification.
func TestPhase13Benchmark(t *testing.T) {
	h := newHarness(t)
	email := "p13-bench@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	h.p13Grant(t, uid, rbac.RoleSecurityAdmin)
	access, _ := h.login(email)

	measure := func(label, path string, workers, per int) {
		var mu sync.Mutex
		var lat []time.Duration
		var wg sync.WaitGroup
		start := time.Now()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < per; i++ {
					s := time.Now()
					req, _ := http.NewRequestWithContext(h.ctx, "GET", h.server.URL+path, nil)
					req.Header.Set("Authorization", "Bearer "+access)
					resp, err := h.server.Client().Do(req)
					if err == nil {
						resp.Body.Close()
					}
					mu.Lock()
					lat = append(lat, time.Since(s))
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		fmt.Printf("BENCH %s n=%d rps=%.1f p50=%v p95=%v p99=%v\n", label, len(lat),
			float64(len(lat))/time.Since(start).Seconds(),
			p13pct(lat, .5).Round(time.Microsecond), p13pct(lat, .95).Round(time.Microsecond), p13pct(lat, .99).Round(time.Microsecond))
	}
	measure("users_me", "/v1/users/me", 1, 200)
	measure("admin_health_rbac", "/v1/admin/health", 1, 200)
	measure("admin_health_conc10", "/v1/admin/health", 10, 20)

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				_ = h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
					return rbac.AppendAudit(h.ctx, tx, rbac.AuditEvent{
						ActorID: &uid, ActorType: "admin", Action: "bench.append", Outcome: rbac.AuditSuccess,
						Metadata: map[string]any{"count": n},
					})
				})
			}
		}(w)
	}
	wg.Wait()
	fmt.Printf("BENCH audit_append n=200 elapsed=%v writes_per_s=%.1f\n", time.Since(start).Round(time.Millisecond), 200/time.Since(start).Seconds())
	vs := time.Now()
	ok, _, err := rbac.VerifyChain(h.ctx, h.db.Pool)
	fmt.Printf("BENCH verify_chain ok=%v err=%v elapsed=%v\n", ok, err, time.Since(vs).Round(time.Millisecond))
}

func TestPhase13LegacyResurrectionBlocked(t *testing.T) {
	h := newHarness(t)
	email := "p13-resurrect@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	// Legacy admin with NO assignments: fallback active.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	set, err := rbac.NewRepository().PermissionsFor(h.ctx, h.db.Pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	if !rbac.Has(set, rbac.PermOpsRead) {
		t.Fatal("legacy fallback expected before migration")
	}
	// Migrate: a real security_admin granter assigns support (which
	// writes the durable marker), then expire+delete all rows.
	granter := h.phase11UserID(t, func() string { h.register("p13-granter2@example.com"); return "p13-granter2@example.com" }())
	h.p13Grant(t, granter, rbac.RoleSecurityAdmin)
	if err := h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return rbac.NewRepository().Assign(h.ctx, tx, granter, uid, rbac.RoleSupport, "resurrection acceptance fixture", nil)
	}); err != nil {
		t.Fatalf("fixture assignment: %v", err)
	}
	set2, err := rbac.NewRepository().PermissionsFor(h.ctx, h.db.Pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	if rbac.Has(set2, rbac.PermOpsRead) && !rbac.Has(set2, rbac.PermAuditRead) {
		t.Fatalf("post-migration legacy fallback leaked: %v", set2)
	}
	if !rbac.Has(set2, rbac.PermOpsRead) || !rbac.Has(set2, rbac.PermAuditRead) {
		t.Fatalf("support assignment permissions missing post-marker: %v", set2)
	}
	// Expire + delete all assignment rows: marker still blocks fallback.
	if _, err := h.db.Pool.Exec(h.ctx, `DELETE FROM user_roles WHERE user_id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	set3, err := rbac.NewRepository().PermissionsFor(h.ctx, h.db.Pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	if len(set3) != 0 {
		t.Fatalf("legacy resurrection after assignment deletion: %v", set3)
	}
}

func TestPhase13HeadMissingFailsClosed(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	actor := uuid.New()
	if _, err := db.Pool.Exec(ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1,'head@example.com','x')`, actor); err != nil {
		t.Fatal(err)
	}
	// Seed one event, then delete the head row as owner: append must fail.
	if err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{ActorID: &actor, ActorType: "user", Action: "test.head", Outcome: rbac.AuditSuccess})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `DELETE FROM audit_chain_head`); err != nil {
		t.Fatal(err)
	}
	err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{ActorID: &actor, ActorType: "user", Action: "test.should.fail", Outcome: rbac.AuditSuccess})
	})
	if err == nil {
		t.Fatal("append silently minted new genesis over existing events")
	}
	var cnt int
	if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("events=%d err=%v, want 1 (no silent reset)", cnt, err)
	}
}

func TestPhase13RestrictedPostingBoundary(t *testing.T) {
	binDir := pgClientBinDir(t)
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	script := filepath.Join("..", "scripts", "postgres_roles.sql")
	psql := "psql"
	if binDir != "" {
		psql = filepath.Join(binDir, "psql")
	}
	apply := exec.Command(psql, dsn,
		"-v", "app_password=app-test-secret", "-v", "worker_password=worker-test-secret",
		"-v", "readonly_password=readonly-test-secret", "-v", "migrator_password=migrator-test-secret",
		"-v", "ON_ERROR_STOP=1", "-q", "-f", script)
	apply.Env = pgClientEnv(binDir)
	if out, err := apply.CombinedOutput(); err != nil {
		t.Fatalf("apply roles: %v\n%s", err, out)
	}
	connectAs := func(user, pass string) (*pgxpool.Pool, string) {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(user, pass)
		pool, err := pgxpool.New(ctx, u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool, u.String()
	}
	appPool, appDSN := connectAs("paysplit_app", "app-test-secret")

	// Apply the staged cutover revocation locally (disposable DB only).
	if _, err := db.Pool.Exec(ctx, `REVOKE INSERT ON ledger_transactions, ledger_entries FROM paysplit_app, paysplit_worker`); err != nil {
		t.Fatal(err)
	}
	// Seed a profile-valid deposit shape as owner (Phase 18 profiles
	// bind postings to durable deposit/wallet/account rows).
	var a, b uuid.UUID
	if _, err := db.Pool.Exec(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side)
		VALUES ('ASSET:PAYSTACK_CLEARING','Paystack clearing','asset','debit') ON CONFLICT (code) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM ledger_accounts WHERE code='ASSET:PAYSTACK_CLEARING'`).Scan(&a); err != nil {
		t.Fatal(err)
	}
	var uid uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ('p13b@example.com','x') RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	var wid uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO wallets (user_id, type) VALUES ($1,'collection') RETURNING id`, uid).Scan(&wid); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side, owner_id, wallet_id)
		VALUES ($1,'Wallet collection','liability','credit',$2,$3) RETURNING id`,
		"LIABILITY:WALLET:"+wid.String(), uid, wid).Scan(&b); err != nil {
		t.Fatal(err)
	}
	var depID uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
		VALUES ($1, 700, 'paystack', 'p13b-dep') RETURNING id`, uid).Scan(&depID); err != nil {
		t.Fatal(err)
	}
	// Direct INSERT must now fail; function posting must succeed.
	if _, err := appPool.Exec(ctx, `INSERT INTO ledger_transactions (reference, kind, description) VALUES ('direct','deposit','x')`); err == nil {
		t.Fatal("direct ledger INSERT permitted after revocation")
	}
	var txID uuid.UUID
	if err := appPool.QueryRow(ctx,
		`SELECT post_ledger_transaction($1,'deposit','boundary ok',NULL,$2,$3,$4)`,
		"deposit:"+depID.String(), []uuid.UUID{a, b}, []string{"debit", "credit"}, []int64{700, 700}).Scan(&txID); err != nil {
		t.Fatalf("function posting under revoked INSERT failed: %v", err)
	}
	// Arbitrary-kind invention through the function must fail.
	if err := appPool.QueryRow(ctx,
		`SELECT post_ledger_transaction($1,'invented_kind','x',NULL,$2,$3,$4)`,
		"p13bad-"+uuid.NewString(), []uuid.UUID{a, b}, []string{"debit", "credit"}, []int64{1, 1}).Scan(&txID); err == nil {
		t.Fatal("arbitrary transaction kind accepted by posting function")
	}
	// Full app over the restricted app-role connection: register+login+wallets.
	appCfg := testConfig(appDSN, "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1")
	appCfg.PaystackEnabled, appCfg.MonnifyEnabled, appCfg.BytidEnabled = false, false, false
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a2, err := app.New(actx, appCfg, log)
	if err != nil {
		t.Fatalf("build restricted app: %v", err)
	}
	defer a2.Close()
	srv := httptest.NewServer(a2.Router)
	defer srv.Close()
	do := func(method, path, token, body string) int {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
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
	if code := do("POST", "/v1/auth/register", "", `{"email":"p13b-flow@example.com","password":"p13b-flow-password","first_name":"P","last_name":"B"}`); code != 201 {
		t.Fatalf("restricted register: %d", code)
	}
	// Login + wallets need the app DSN's own tokens: use harness-style raw calls.
	resp, err := http.Post(srv.URL+"/v1/auth/login", "application/json", strings.NewReader(`{"email":"p13b-flow@example.com","password":"p13b-flow-password"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("restricted login: %v status=%v", err, resp.StatusCode)
	}
	var loginOut struct {
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginOut)
	resp.Body.Close()
	if code := do("GET", "/v1/wallets", loginOut.Data.AccessToken, ""); code != 200 {
		t.Fatalf("restricted wallets: %d", code)
	}
	_ = ledger.SeedSystemAccounts
	_ = dataprotection.RedactString
}
