package tests

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/notification"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/internal/user"
	webhooksvc "github.com/Podugboch/PaySplit/internal/webhook"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Phase 12 (Security 2.0): data-protection acceptance tests on isolated
// embedded PostgreSQL with synthetic data and fake providers.

func TestPhase12WebhookPayloadEncryptedProjectionStored(t *testing.T) {
	h := newHarness(t)
	email := "phase12-webhook@example.com"
	h.register(email)
	h.sendDeposit("phase12-ref-1", 1234500, email)
	h.drainJobs()

	var payload string
	var enc *string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT payload::text, payload_encrypted FROM webhook_events WHERE provider='paystack' ORDER BY received_at DESC LIMIT 1`).Scan(&payload, &enc); err != nil {
		t.Fatalf("read webhook row: %v", err)
	}
	if enc == nil || !strings.HasPrefix(*enc, "v1.") {
		t.Fatalf("raw payload not encrypted at rest: %q", payload)
	}
	acct := h.ensureCollectionAccount(email)
	if strings.Contains(payload, acct) {
		t.Fatal("full receiver account number leaked into stored projection")
	}
	if strings.Contains(payload, email) {
		t.Fatal("customer email leaked into stored projection")
	}
	for _, keep := range []string{"phase12-ref-1", "1234500"} {
		if !strings.Contains(payload, keep) {
			t.Fatalf("projection dropped required evidence %q: %s", keep, payload)
		}
	}
	// Deposit raw_event is likewise projected.
	var rawEvent string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT raw_event::text FROM salary_deposits WHERE provider_reference='phase12-ref-1'`).Scan(&rawEvent); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawEvent, acct) || strings.Contains(rawEvent, email) {
		t.Fatalf("salary_deposits.raw_event leaked sensitive values: %s", rawEvent)
	}
}

func TestPhase12TokenTriggerDirectSQL(t *testing.T) {
	h := newHarness(t)
	email := "phase12-trigger@example.com"
	access, _ := h.registerAndLoginTokens(t, email)
	uid := h.phase11UserID(t, email)
	urepo := user.NewRepository()

	// Raw SQL suspension still bumps version via trigger.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)
	// Raw SQL reactivation: version bumped again, old token stays dead.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET status='active' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/users/me", nil, access, http.StatusUnauthorized)

	// Monotonicity clamp: direct rollback of token_version is neutralized.
	u2, err := urepo.GetByID(h.ctx, h.db.Pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET token_version = 0 WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	u3, err := urepo.GetByID(h.ctx, h.db.Pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	if u3.TokenVersion < u2.TokenVersion {
		t.Fatalf("token_version regressed: %d -> %d", u2.TokenVersion, u3.TokenVersion)
	}
	// Fresh login still works for the active account.
	h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusOK)
}

func TestPhase12LedgerBalanceTrigger(t *testing.T) {
	h := newHarness(t)
	var acctA, acctB uuid.UUID
	// Dedicated fresh accounts (known normal sides, zero balances) so the
	// seeded postings are deterministic regardless of harness state.
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side) VALUES ('ASSET:P12TEST_A','P12 A','asset','debit') RETURNING id`).Scan(&acctA); err != nil {
		// ON CONFLICT fallback: reuse existing rows with those codes.
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM ledger_accounts WHERE code='ASSET:P12TEST_A'`).Scan(&acctA); err != nil {
			t.Fatalf("seed account A: %v", err)
		}
	}
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side) VALUES ('LIABILITY:P12TEST_B','P12 B','liability','credit') RETURNING id`).Scan(&acctB); err != nil {
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM ledger_accounts WHERE code='LIABILITY:P12TEST_B'`).Scan(&acctB); err != nil {
			t.Fatalf("seed account B: %v", err)
		}
	}

	balA, balB := int64(0), int64(0)
	normalA, normalB := "", ""
	{
		rowsB, err := h.db.Pool.Query(h.ctx, `SELECT id, balance, normal_side FROM ledger_accounts WHERE id = ANY($1)`, []uuid.UUID{acctA, acctB})
		if err != nil {
			t.Fatal(err)
		}
		for rowsB.Next() {
			var id uuid.UUID
			var bal int64
			var ns string
			if err := rowsB.Scan(&id, &bal, &ns); err != nil {
				t.Fatal(err)
			}
			if id == acctA {
				balA, normalA = bal, ns
			} else {
				balB, normalB = bal, ns
			}
		}
		rowsB.Close()
	}
	after := func(bal int64, normal, dir string, amt int64) int64 {
		d := amt
		if dir != normal {
			d = -amt
		}
		return bal + d
	}
	insertBalanced := func(reference string, secondAmount int64) error {
		return h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var txID uuid.UUID
			if err := tx.QueryRow(h.ctx, `INSERT INTO ledger_transactions (reference, kind, description)
				VALUES ($1,'deposit','test') RETURNING id`, reference).Scan(&txID); err != nil {
				return err
			}
			if _, err := tx.Exec(h.ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
				VALUES ($1::uuid,$2::uuid,'debit',100,$3::bigint,$4::bigint)`, txID, acctA, balA, after(balA, normalA, "debit", 100)); err != nil {
				return err
			}
			_, err := tx.Exec(h.ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
				VALUES ($1::uuid,$2::uuid,'credit',$3::bigint,$4::bigint,$5::bigint)`, txID, acctB, secondAmount, balB, after(balB, normalB, "credit", secondAmount))
			return err
		})
	}
	if err := insertBalanced("p12-balanced-"+uuid.NewString(), 100); err != nil {
		t.Fatalf("balanced posting rejected: %v", err)
	}
	if err := insertBalanced("p12-unbalanced-"+uuid.NewString(), 99); err == nil {
		t.Fatal("unbalanced posting committed (deferred balance trigger missing)")
	}

	// Signed-delta chain semantics (acceptance review): for a
	// credit-normal account, a DEBIT entry must *decrease* the balance.
	// Forge balance_after as before+amount (magnitude-only) on the
	// credit-normal account B and expect rejection.
	forged := func() error {
		return h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var txID uuid.UUID
			if err := tx.QueryRow(h.ctx, `INSERT INTO ledger_transactions (reference, kind, description) VALUES ($1,'deposit','forged') RETURNING id`, "p12-forged-"+uuid.NewString()).Scan(&txID); err != nil {
				return err
			}
			if _, err := tx.Exec(h.ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
				VALUES ($1::uuid,$2::uuid,'debit',100,$3::bigint,$4::bigint)`, txID, acctA, balA, after(balA, normalA, "debit", 100)); err != nil {
				return err
			}
			// B is credit-normal: debit of 100 from balB must end at balB-100,
			// not balB+100. Forge the latter.
			if balB-100 < 0 {
				// Cannot forge below zero meaningfully; still expect rejection
				// (either negative-balance or chain mismatch).
			}
			_, err := tx.Exec(h.ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
				VALUES ($1::uuid,$2::uuid,'debit',100,$3::bigint,$4::bigint)`, txID, acctB, balB, balB+100)
			return err
		})
	}
	if err := forged(); err == nil {
		t.Fatal("forged balance chain (wrong signed delta) committed")
	}
	// Empty finalized transaction must be rejected at commit.
	{
		err := h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := tx.Exec(h.ctx, `INSERT INTO ledger_transactions (reference, kind, description) VALUES ($1,'deposit','empty')`, "p12-empty-"+uuid.NewString())
			return err
		})
		if err == nil {
			t.Fatal("empty ledger transaction committed")
		}
	}
}

func TestPhase12ProvenanceImmutable(t *testing.T) {
	h := newHarness(t)
	email := "phase12-prov@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)
	var pid uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO provenance_entries (user_id, kind, bucket, amount_kobo, reference)
		VALUES ($1,'credit_unconfirmed','unconfirmed',100,$2) RETURNING id`, uid, "p12-prov-"+uuid.NewString()).Scan(&pid); err != nil {
		t.Fatalf("seed provenance: %v", err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE provenance_entries SET amount_kobo = 999 WHERE id = $1`, pid); err == nil {
		t.Fatal("provenance entry UPDATE permitted (immutability trigger missing)")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `DELETE FROM provenance_entries WHERE id = $1`, pid); err == nil {
		t.Fatal("provenance entry DELETE permitted")
	}
}

func TestPhase12DemographicsEncryptionAndBackfill(t *testing.T) {
	h := newHarness(t)
	email := "phase12-kyc@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)

	cipher, err := dataprotection.ParseKeys(h.cfg.DataEncryptionKeys, h.cfg.DataEncryptionCurrentKID)
	if err != nil {
		t.Fatal(err)
	}
	repo := kyc.NewRepositoryWithCipher(cipher)

	var vid uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO kyc_verifications (user_id, provider, id_type, identifier_masked, status, metadata)
		VALUES ($1,'bytid','nin','****1234','pending','{}') RETURNING id`, uid).Scan(&vid); err != nil {
		t.Fatalf("seed verification: %v", err)
	}
	if err := repo.SetVerifiedDemographics(h.ctx, h.db.Pool, vid, "Adaeze", "Okafor", "1990-01-01"); err != nil {
		t.Fatal(err)
	}
	var plainFirst string
	var cipherFirst *string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT verified_first_name, verified_first_name_cipher FROM kyc_verifications WHERE id=$1`, vid).Scan(&plainFirst, &cipherFirst); err != nil {
		t.Fatal(err)
	}
	if plainFirst != "" || cipherFirst == nil || strings.Contains(*cipherFirst, "Adaeze") {
		t.Fatalf("plaintext demographics persisted: plain=%q cipher=%v", plainFirst, cipherFirst)
	}
	got, err := repo.GetByID(h.ctx, h.db.Pool, uid, vid)
	if err != nil {
		t.Fatal(err)
	}
	if got.VerifiedFirstName != "Adaeze" || got.VerifiedLastName != "Okafor" || got.VerifiedDOB != "1990-01-01" {
		t.Fatalf("decrypted demographics mismatch: %+v", got)
	}

	// Legacy plaintext row → resumable backfill encrypts and blanks it.
	var vid2 uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO kyc_verifications (user_id, provider, id_type, identifier_masked, status, metadata, verified_first_name, verified_last_name, verified_dob)
		VALUES ($1,'bytid','nin','****5678','pending','{}','Legacy','Person','1980-05-05') RETURNING id`, uid).Scan(&vid2); err != nil {
		t.Fatal(err)
	}
	n, err := repo.BackfillDemographicsEncryption(h.ctx, h.db.Pool, 10)
	if err != nil || n < 1 {
		t.Fatalf("backfill n=%d err=%v", n, err)
	}
	var plain2 string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT verified_first_name FROM kyc_verifications WHERE id=$1`, vid2).Scan(&plain2); err != nil {
		t.Fatal(err)
	}
	if plain2 != "" {
		t.Fatalf("backfill left plaintext: %q", plain2)
	}
	got2, err := repo.GetByID(h.ctx, h.db.Pool, uid, vid2)
	if err != nil || got2.VerifiedFirstName != "Legacy" {
		t.Fatalf("backfilled decrypt: %+v err=%v", got2, err)
	}
	// Idempotent: second run is a no-op for completed rows.
	n2, err := repo.BackfillDemographicsEncryption(h.ctx, h.db.Pool, 10)
	if err != nil || n2 != 0 {
		t.Fatalf("backfill not idempotent: n=%d err=%v", n2, err)
	}
}

func TestPhase12RetentionPurges(t *testing.T) {
	h := newHarness(t)
	email := "phase12-retention@example.com"
	h.register(email)
	uid := h.phase11UserID(t, email)

	seedEvent := func(eventID, status string, processedAgeDays int, pendingDeposit bool) {
		processed := time.Now().Add(-time.Duration(processedAgeDays) * 24 * time.Hour)
		if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256, payload, payload_encrypted, status, processed_at)
			VALUES ('paystack',$1,'charge.success','hash',$2::jsonb,'v1.k1.dummy','processing',NULL)`, eventID, `{"reference":"x"}`); err != nil {
			t.Fatal(err)
		}
		if status == "processed" {
			if _, err := h.db.Pool.Exec(h.ctx, `UPDATE webhook_events SET status='processed', processed_at=$2 WHERE event_id=$1`, eventID, processed); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := h.db.Pool.Exec(h.ctx, `UPDATE webhook_events SET updated_at=$2 WHERE event_id=$1`, eventID, processed); err != nil {
				t.Fatal(err)
			}
		}
		if pendingDeposit {
			if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference, status, classification_status)
				VALUES ($1,1000,'paystack',$2,'received','pending_evidence')`, uid, eventID); err != nil {
				// event_id format handled by caller passing bare reference.
				t.Fatalf("seed pending deposit: %v", err)
			}
		}
	}
	seedEvent("p12-old-processed", "processed", 40, false)
	seedEvent("p12-old-processing", "processing", 40, false)
	seedEvent("ref-pending", "processed", 40, true)

	repo := webhooksvc.NewRepository()
	n, err := repo.PurgeExpiredRawPayloads(h.ctx, h.db.Pool, time.Now().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("purged=%d, want exactly 1 (processed+old, no pending deposit)", n)
	}
	counts := map[string]int{}
	for _, eid := range []string{"p12-old-processed", "p12-old-processing", "ref-pending"} {
		var c int
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT COUNT(*) FROM webhook_events WHERE event_id=$1 AND payload_encrypted IS NOT NULL`, eid).Scan(&c); err != nil {
			t.Fatal(err)
		}
		counts[eid] = c
	}
	if counts["p12-old-processed"] != 0 || counts["p12-old-processing"] != 1 || counts["ref-pending"] != 1 {
		t.Fatalf("purge results: %v", counts)
	}

	// Notification body purge (terminal rows past retention only).
	var nid uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO notifications (user_id, channel, type, recipient, subject, body, status, created_at)
		VALUES ($1,'email','payout_result','x@example.com','Transfer success','secret body','sent', now() - interval '100 days') RETURNING id`, uid).Scan(&nid); err != nil {
		t.Fatal(err)
	}
	nrepo := notification.NewRepository()
	purged, err := nrepo.PurgeExpiredBodies(h.ctx, h.db.Pool, time.Now().Add(-90*24*time.Hour))
	if err != nil || purged < 1 {
		t.Fatalf("notification purge n=%d err=%v", purged, err)
	}
	var body string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT body FROM notifications WHERE id=$1`, nid).Scan(&body); err != nil || body != "" {
		t.Fatalf("body retained after purge: %q err=%v", body, err)
	}
}

func pgClientBinDir(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("psql"); err == nil {
		if _, err := exec.LookPath("pg_dump"); err == nil {
			return ""
		}
	}
	home, _ := os.UserHomeDir()
	cand := filepath.Join(home, "work/.pgbin/client18/usr/lib/postgresql/18/bin")
	if _, err := os.Stat(filepath.Join(cand, "psql")); err == nil {
		if _, err := os.Stat(filepath.Join(cand, "pg_dump")); err == nil {
			return cand
		}
	}
	t.Skip("postgresql client binaries unavailable in this environment (psql/pg_dump not on PATH and no home-extracted copy)")
	return ""
}

func pgClientEnv(binDir string) []string {
	env := os.Environ()
	if binDir != "" {
		home, _ := os.UserHomeDir()
		env = append(env,
			"PATH="+binDir+":"+os.Getenv("PATH"),
			"LD_LIBRARY_PATH="+filepath.Join(home, "work/.pgbin/runtime/lib")+":"+os.Getenv("LD_LIBRARY_PATH"),
		)
	}
	return env
}

func TestPhase12RoleSeparation(t *testing.T) {
	binDir := pgClientBinDir(t)
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()

	// Apply the ACTUAL provisioning script over the admin (owner) connection.
	script := filepath.Join("..", "scripts", "postgres_roles.sql")
	psql := "psql"
	if binDir != "" {
		psql = filepath.Join(binDir, "psql")
	}
	apply := exec.Command(psql, dsn,
		"-v", "app_password=app-test-secret",
		"-v", "worker_password=worker-test-secret",
		"-v", "readonly_password=readonly-test-secret",
		"-v", "migrator_password=migrator-test-secret",
		"-v", "ON_ERROR_STOP=1", "-q", "-f", script)
	apply.Env = pgClientEnv(binDir)
	if out, err := apply.CombinedOutput(); err != nil {
		t.Fatalf("apply postgres_roles.sql: %v\n%s", err, out)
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
	workerPool, workerDSN := connectAs("paysplit_worker", "worker-test-secret")
	roPool, _ := connectAs("paysplit_readonly", "readonly-test-secret")

	// --- Restricted application workflow over the API role (real HTTP) ---
	appCfg := testConfig(appDSN, "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1")
	// testConfig points providers at the unreachable URLs above; disable
	// Paystack/Monnify/Bytid so app.New does not require live fakes.
	appCfg.PaystackEnabled = false
	appCfg.MonnifyEnabled = false
	appCfg.BytidEnabled = false
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	appAPI, err := app.New(actx, appCfg, log)
	if err != nil {
		t.Fatalf("build app-role app: %v", err)
	}
	defer appAPI.Close()
	srv := httptest.NewServer(appAPI.Router)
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
	if code := do("POST", "/v1/auth/register", "", `{"email":"role-flow@example.com","password":"role-flow-password","first_name":"Ro","last_name":"Le"}`); code != http.StatusCreated {
		t.Fatalf("app-role register: %d, want 201", code)
	}
	// login via helper that returns tokens (raw HTTP to capture body)
	login := func() (string, string) {
		resp, err := http.Post(srv.URL+"/v1/auth/login", "application/json", strings.NewReader(`{"email":"role-flow@example.com","password":"role-flow-password"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Data struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			} `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 {
			t.Fatalf("app-role login: status=%d err=%v", resp.StatusCode, err)
		}
		return out.Data.AccessToken, out.Data.RefreshToken
	}
	access, _ := login()
	if code := do("GET", "/v1/users/me", access, ""); code != http.StatusOK {
		t.Fatalf("app-role profile: %d, want 200", code)
	}
	if code := do("GET", "/v1/wallets", access, ""); code != http.StatusOK {
		t.Fatalf("app-role wallets: %d, want 200", code)
	}

	// --- Restricted worker workflow: claim + process + complete a job ---
	workerCfg := testConfig(workerDSN, "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1")
	workerCfg.PaystackEnabled = false
	workerCfg.MonnifyEnabled = false
	workerCfg.BytidEnabled = false
	workerCfg.AutoMigrate = false
	// Seed system ledger accounts as owner so the worker-role app's
	// startup seeding (ON CONFLICT DO NOTHING) needs no INSERT privilege.
	if err := ledger.SeedSystemAccounts(ctx, db.Pool); err != nil {
		t.Fatalf("seed system accounts (owner): %v", err)
	}
	appWorker, err := app.New(ctx, workerCfg, log)
	if err != nil {
		t.Fatalf("build worker-role app: %v", err)
	}
	defer appWorker.Close()
	ran := make(chan struct{}, 1)
	runner := appWorker.NewRunner()
	runner.Register("p12_probe", func(ctx context.Context, payload json.RawMessage) error {
		select {
		case ran <- struct{}{}:
		default:
		}
		return nil
	})
	q := worker.NewQueue()
	if err := q.Enqueue(ctx, db.Pool, "p12_probe", map[string]string{"probe": "1"}, time.Now()); err != nil {
		t.Fatalf("enqueue probe job (owner): %v", err)
	}
	if _, err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("worker-role RunOnce: %v", err)
	}
	select {
	case <-ran:
	default:
		t.Fatal("probe job handler did not run under worker role")
	}

	// --- Denied operations for runtime roles (real restricted conns) ---
	// Seed one balanced ledger pair + audit row as owner.
	var seedIDs []uuid.UUID
	rowsSeed, err := db.Pool.Query(ctx, `SELECT id FROM ledger_accounts ORDER BY id LIMIT 2`)
	if err != nil {
		t.Fatal(err)
	}
	for rowsSeed.Next() {
		var id uuid.UUID
		if err := rowsSeed.Scan(&id); err != nil {
			t.Fatal(err)
		}
		seedIDs = append(seedIDs, id)
	}
	rowsSeed.Close()
	if len(seedIDs) < 2 {
		for _, a := range [][2]string{{"ASSET:TEST_A", "Test A"}, {"ASSET:TEST_B", "Test B"}} {
			if _, err := db.Pool.Exec(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side) VALUES ($1,$2,'asset','debit') ON CONFLICT (code) DO NOTHING`, a[0], a[1]); err != nil {
				t.Fatal(err)
			}
		}
		rowsSeed2, err := db.Pool.Query(ctx, `SELECT id FROM ledger_accounts ORDER BY id LIMIT 2`)
		if err != nil {
			t.Fatal(err)
		}
		for rowsSeed2.Next() {
			var id uuid.UUID
			if err := rowsSeed2.Scan(&id); err != nil {
				t.Fatal(err)
			}
			seedIDs = append(seedIDs, id)
		}
		rowsSeed2.Close()
	}
	var seedTx uuid.UUID
	// Deterministic seed on fresh zero-balance accounts (debit-normal A,
	// credit-normal B) so chain/non-negative trigger checks pass exactly.
	var sA, sB uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side) VALUES ('ASSET:P12ROLE_A','P12 role A','asset','debit') ON CONFLICT (code) DO UPDATE SET code = EXCLUDED.code RETURNING id`).Scan(&sA); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side) VALUES ('LIABILITY:P12ROLE_B','P12 role B','liability','credit') ON CONFLICT (code) DO UPDATE SET code = EXCLUDED.code RETURNING id`).Scan(&sB); err != nil {
		t.Fatal(err)
	}
	if err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO ledger_transactions (reference, kind, description) VALUES ('p12-role-seed','test','seed') RETURNING id`).Scan(&seedTx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after) VALUES ($1,$2,'debit',100,0,100)`,
			seedTx, sA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after) VALUES ($1,$2,'credit',100,0,100)`,
			seedTx, sB)
		return err
	}); err != nil {
		t.Fatalf("seed balanced entries: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO audit_logs (actor_type, action, entity) VALUES ('system','p12.seed','test')`); err != nil {
		t.Fatal(err)
	}

	forbiddenApp := []string{
		`ALTER TABLE ledger_entries DISABLE TRIGGER ledger_entries_immutable`,
		`CREATE TABLE p12_forbidden (id int)`,
		`DROP TABLE users`,
		"UPDATE ledger_entries SET amount_kobo = 1 WHERE transaction_id = '" + seedTx.String() + "'",
		`DELETE FROM ledger_entries`,
		`DELETE FROM audit_logs`,
		`TRUNCATE ledger_entries`,
		`SET ROLE paysplit_migrator`,
	}
	for _, query := range forbiddenApp {
		if _, err := appPool.Exec(ctx, query); err == nil {
			t.Fatalf("app role PERMITTED forbidden operation: %s", query)
		}
	}
	// Worker must not reach auth tables or escalate users beyond KYC columns.
	workerDenied := []string{
		`SELECT token_hash FROM auth_refresh_tokens LIMIT 1`,
		`INSERT INTO auth_sessions (id, user_id, token_version, expires_at) VALUES (gen_random_uuid(), gen_random_uuid(), 1, now())`,
		`UPDATE users SET password_hash = 'pwned'`,
		`UPDATE users SET role = 'admin'`,
		`UPDATE users SET status = 'suspended'`,
	}
	for _, query := range workerDenied {
		if _, err := workerPool.Exec(ctx, query); err == nil {
			t.Fatalf("worker role PERMITTED forbidden operation: %s", query)
		}
	}
	// Readonly: views work, base sensitive tables do not.
	var role string
	if err := roPool.QueryRow(ctx, `SELECT role FROM reporting_users LIMIT 1`).Scan(&role); err != nil {
		t.Fatalf("readonly reporting_users view denied: %v", err)
	}
	readonlyDenied := []string{
		`SELECT password_hash FROM users LIMIT 1`,
		`SELECT token_hash FROM auth_refresh_tokens LIMIT 1`,
		`SELECT payload_encrypted FROM webhook_events LIMIT 1`,
		`SELECT verified_first_name FROM kyc_verifications LIMIT 1`,
		`INSERT INTO users (email, password_hash) VALUES ('ro@example.com','x')`,
	}
	for _, query := range readonlyDenied {
		if _, err := roPool.Exec(ctx, query); err == nil {
			t.Fatalf("readonly role PERMITTED forbidden operation: %s", query)
		}
	}
	// Token-version monotonicity holds even for the runtime role's direct SQL.
	var uid uuid.UUID
	if err := appPool.QueryRow(ctx, `SELECT id FROM users WHERE email='role-flow@example.com'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	if _, err := appPool.Exec(ctx, `UPDATE users SET token_version = 0 WHERE id = $1`, uid); err != nil {
		t.Fatalf("app role token_version clamp update failed: %v", err)
	}
	var tv int64
	if err := appPool.QueryRow(ctx, `SELECT token_version FROM users WHERE id = $1`, uid).Scan(&tv); err != nil {
		t.Fatal(err)
	}
	if tv < 1 {
		t.Fatalf("runtime role regressed token_version to %d", tv)
	}
	_ = workerPool
}

func TestPhase12EncryptedBackupRestore(t *testing.T) {
	binDir := pgClientBinDir(t)
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg unavailable for backup e2e")
	}
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if _, err := db.Pool.Exec(ctx, `INSERT INTO users (email, password_hash, first_name, last_name)
		VALUES ('backup-marker@example.com','x','Bk','Up')`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("test-backup-passphrase-not-a-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Phase 20: backup script requires an Ed25519 signing key + identity.
	signKey := filepath.Join(dir, "sign-key.pem")
	signPub := filepath.Join(dir, "sign-pub.pem")
	if out, err := exec.Command("openssl", "genpkey", "-algorithm", "ED25519", "-out", signKey).CombinedOutput(); err != nil {
		t.Fatalf("gen signing key: %v\n%s", err, out)
	}
	if out, err := exec.Command("openssl", "pkey", "-in", signKey, "-pubout", "-out", signPub).CombinedOutput(); err != nil {
		t.Fatalf("derive pubkey: %v\n%s", err, out)
	}
	script := filepath.Join("..", "scripts", "backup-encrypted.sh")
	outDir := filepath.Join(dir, "backups")
	cmd := exec.Command("bash", script, outDir)
	cmd.Env = append(pgClientEnv(binDir), "DATABASE_URL="+dsn, "BACKUP_PASSPHRASE_FILE="+passFile,
		"BACKUP_SIGNING_KEY="+signKey, "BACKUP_KEY_ID=phase12-test-key", "BACKUP_ENV_ID=phase12-test-env")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("backup script: %v\n%s", err, out)
	}
	// No plaintext dump may exist anywhere in the output dir.
	plain, _ := filepath.Glob(filepath.Join(outDir, "*.sql"))
	if len(plain) != 0 {
		t.Fatalf("plaintext dump files present: %v", plain)
	}
	entries, _ := os.ReadDir(outDir)
	var encFile string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql.gpg") {
			encFile = filepath.Join(outDir, e.Name())
		}
	}
	if encFile == "" {
		t.Fatal("no encrypted backup produced")
	}
	raw, _ := os.ReadFile(encFile)
	if strings.Contains(string(raw), "backup-marker@example.com") {
		t.Fatal("plaintext marker leaked into encrypted backup")
	}
	// Corruption must be rejected by the restore checksum step.
	corrupt := encFile + ".corrupt"
	cdata := append([]byte{}, raw...)
	cdata[len(cdata)-1] ^= 0xff
	if err := os.WriteFile(corrupt, cdata, 0o600); err != nil {
		t.Fatal(err)
	}
	sha, _ := os.ReadFile(encFile + ".sha256")
	if err := os.WriteFile(corrupt+".sha256", sha, 0o600); err != nil {
		t.Fatal(err)
	}
	restore := filepath.Join("..", "scripts", "restore-encrypted.sh")
	u, _ := url.Parse(dsn)
	u.Path = "/restore_target"
	admin2, err := database.Open(ctx, dsn, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer admin2.Close()
	if _, err := admin2.Pool.Exec(ctx, `CREATE DATABASE restore_target`); err != nil {
		t.Fatalf("create restore target db: %v", err)
	}
	bad := exec.Command("bash", restore, corrupt, u.String())
	bad.Env = append(pgClientEnv(binDir), "BACKUP_PASSPHRASE_FILE="+passFile, "BACKUP_PUBKEY="+signPub, "RESTORE_ADMIN_URL="+u.String(), "BACKUP_INDEX="+filepath.Join(outDir, "backup-index.log"))
	if out, err := bad.CombinedOutput(); err == nil {
		t.Fatalf("corrupted backup restore unexpectedly succeeded:\n%s", out)
	}
	// The corrupted attempt may have partially created objects in the
	// target; recreate it empty so the good restore is into a fresh DB.
	if _, err := admin2.Pool.Exec(ctx, `DROP DATABASE restore_target`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin2.Pool.Exec(ctx, `CREATE DATABASE restore_target`); err != nil {
		t.Fatal(err)
	}
	// Restore the good backup once, into the pristine target database.
	good := exec.Command("bash", restore, encFile, u.String())
	good.Env = append(pgClientEnv(binDir), "BACKUP_PASSPHRASE_FILE="+passFile, "BACKUP_PUBKEY="+signPub, "RESTORE_ADMIN_URL="+u.String(), "BACKUP_INDEX="+filepath.Join(outDir, "backup-index.log"))
	if out, err := good.CombinedOutput(); err != nil {
		t.Fatalf("restore failed: %v\n%s", err, out)
	}
	rdb, err := database.Open(ctx, u.String(), 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer rdb.Close()
	var cnt int
	if err := rdb.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE email='backup-marker@example.com'`).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("restored marker count=%d err=%v", cnt, err)
	}
}
