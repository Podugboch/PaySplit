package tests

// Phase 18: restricted-role probes + genuine 00029 -> 00030 upgrade.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/integritymonitor"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// §19: actual restricted app role — fabricated profiles, direct
// projection edits and audit tampering are denied; legitimate
// profile posting succeeds under the same role.
func TestPhase18RestrictedRoleProbes(t *testing.T) {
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
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("paysplit_app", "app-test-secret")
	appPool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer appPool.Close()

	if _, err := db.Pool.Exec(ctx, `REVOKE INSERT ON ledger_transactions, ledger_entries FROM paysplit_app, paysplit_worker`); err != nil {
		t.Fatal(err)
	}
	// Seed a profile-valid shape as owner.
	if _, err := db.Pool.Exec(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side)
		VALUES ('ASSET:PAYSTACK_CLEARING','Paystack clearing','asset','debit') ON CONFLICT (code) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	var clearingID, walletAcct uuid.UUID
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM ledger_accounts WHERE code='ASSET:PAYSTACK_CLEARING'`).Scan(&clearingID); err != nil {
		t.Fatal(err)
	}
	var uid uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ('p18r@example.com','x') RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	var wid uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO wallets (user_id, type) VALUES ($1,'collection') RETURNING id`, uid).Scan(&wid); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side, owner_id, wallet_id)
		VALUES ($1,'Wallet collection','liability','credit',$2,$3) RETURNING id`,
		"LIABILITY:WALLET:"+wid.String(), uid, wid).Scan(&walletAcct); err != nil {
		t.Fatal(err)
	}
	var depID uuid.UUID
	if err := db.Pool.QueryRow(ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
		VALUES ($1, 700, 'paystack', 'p18r-dep') RETURNING id`, uid).Scan(&depID); err != nil {
		t.Fatal(err)
	}

	// Fabricated amount (profile mismatch) denied under app role.
	if _, err := appPool.Exec(ctx, `SELECT post_ledger_transaction($1,'deposit','probe',NULL,$2,$3,$4)`,
		"deposit:"+depID.String(), []uuid.UUID{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{701, 701}); err == nil {
		t.Fatal("restricted role fabricated amount accepted")
	}
	// Reused/fabricated deposit identity denied.
	if _, err := appPool.Exec(ctx, `SELECT post_ledger_transaction($1,'deposit','probe',NULL,$2,$3,$4)`,
		"deposit:"+uuid.NewString(), []uuid.UUID{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{700, 700}); err == nil {
		t.Fatal("restricted role fabricated deposit accepted")
	}
	// Direct wallet projection edit denied (deferred invariant).
	if _, err := appPool.Exec(ctx, `UPDATE wallets SET available_balance = available_balance + 5 WHERE id=$1`, wid); err == nil {
		t.Fatal("restricted role direct wallet edit accepted")
	}
	// Direct ledger projection edit denied.
	if _, err := appPool.Exec(ctx, `UPDATE ledger_accounts SET balance = balance + 5 WHERE id=$1`, clearingID); err == nil {
		t.Fatal("restricted role direct ledger projection edit accepted")
	}
	// Audit tampering denied.
	if _, err := appPool.Exec(ctx, `DELETE FROM audit_events`); err == nil {
		t.Fatal("restricted role audit delete accepted")
	}
	if _, err := appPool.Exec(ctx, `UPDATE audit_events SET action='x'`); err == nil {
		t.Fatal("restricted role audit update accepted")
	}
	// Legitimate profile posting succeeds under the same role.
	var txID uuid.UUID
	if err := appPool.QueryRow(ctx, `SELECT post_ledger_transaction($1,'deposit','ok',NULL,$2,$3,$4)`,
		"deposit:"+depID.String(), []uuid.UUID{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{700, 700}).Scan(&txID); err != nil {
		t.Fatalf("legitimate restricted posting failed: %v", err)
	}
	// Same-role projection sync (AdjustProjection equivalent) succeeds.
	if _, err := appPool.Exec(ctx, `UPDATE wallets SET available_balance = available_balance + 700 WHERE id=$1`, wid); err != nil {
		t.Fatalf("legitimate restricted projection update failed: %v", err)
	}
}

// §26: genuine 00029 -> 00030 upgrade preserving financial state;
// interrupted-then-rerun migration is safe (goose idempotency is
// exercised by the double Migrate call).
func TestPhase18MigrationStaged(t *testing.T) {
	root := t.TempDir()
	port := freeTCPPort(t)
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).Database("postgres").Username("postgres").Password("postgres").
		RuntimePath(filepath.Join(root, "runtime")).DataPath(filepath.Join(root, "data")).
		CachePath(pgCachePathForVersion(filepath.Join(root, "cache"))).Logger(nil)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Stop() }()
	ctx := context.Background()
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
	if err := database.Migrate(ctx, dsn, subsetFS(t, 29)); err != nil {
		t.Fatalf("migrate to 29: %v", err)
	}
	pool, err := database.Open(ctx, dsn, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	// Seed state that must survive: user, wallet + ledger account,
	// deposit, and a webhook event with Phase 17 columns.
	var uid, wid, depID uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ('p18mig@example.com','x') RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO wallets (user_id, type) VALUES ($1,'collection') RETURNING id`, uid).Scan(&wid); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side, owner_id, wallet_id)
		VALUES ($1,'Wallet','liability','credit',$2,$3)`, "LIABILITY:WALLET:"+wid.String(), uid, wid); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
		VALUES ($1, 5000, 'paystack', 'p18mig-dep') RETURNING id`, uid).Scan(&depID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256, payload, status, signature_kid)
		VALUES ('paystack','evt-p18mig','charge.success','abc','{}'::jsonb,'processed','whk_test')`); err != nil {
		t.Fatal(err)
	}
	// In-flight state that must survive 00029 -> 00030 untouched:
	// pending payout, ambiguous (unknown) intent + submitted attempt,
	// a running job claim, a webhook conflict, a due schedule.
	var benID, execID, allocID, payoutID, intentID, attemptID, jobID uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO beneficiaries (user_id, name, bank_code, bank_name, account_number, account_name, status)
		VALUES ($1,'Mother','058','Test Bank','0123456789','Mother','active') RETURNING id`, uid).Scan(&benID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO split_executions (user_id, salary_deposit_id, reference, source, incoming_amount_kobo, total_allocated_kobo, status)
		VALUES ($1,$2,'split:p18mig','webhook',5000,5000,'processing') RETURNING id`, uid, depID).Scan(&execID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO split_allocations (execution_id, beneficiary_id, kind, amount_kobo, status)
		VALUES ($1,$2,'payout',5000,'pending') RETURNING id`, execID, benID).Scan(&allocID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO payouts (user_id, execution_id, allocation_id, beneficiary_id, amount_kobo, reference, recipient_code, status)
		VALUES ($1,$2,$3,$4,5000,'payout:p18mig','RCP_test','pending') RETURNING id`, uid, execID, allocID, benID).Scan(&payoutID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO payment_intents (user_id, payout_id, amount_kobo, state, provider, provider_reference)
		VALUES ($1,$2,5000,'unknown','paystack','paystack:p18mig-attempt') RETURNING id`, uid, payoutID).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO payment_attempts (intent_id, attempt_no, provider, provider_reference, state)
		VALUES ($1,1,'paystack','paystack:p18mig-attempt','unknown') RETURNING id`, intentID).Scan(&attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `UPDATE payment_intents SET current_attempt_id=$2 WHERE id=$1`, intentID, attemptID); err != nil {
		t.Fatal(err)
	}
	jobID = uuid.New()
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO jobs (id, type, payload, status, attempts, locked_by, lease_expires_at, fencing_token, run_at)
		VALUES ($1,'process_payout','{}'::jsonb,'running',3,'worker-mig',now()+interval '5 minutes',7,now())`, jobID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256, payload, status, conflict_detected_at)
		VALUES ('paystack','evt-p18mig-conflict','charge.success','def','{}'::jsonb,'failed',now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO salary_schedules (user_id, frequency, day_of_month, next_run_at, is_active) VALUES ($1,'monthly',1,now(),true)`, uid); err != nil {
		t.Fatalf("schedule seed: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to 30: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate 30: %v", err)
	}
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("version=%d err=%v want 31", v, err)
	}
	// Preserved state.
	var amt int64
	if err := pool.Pool.QueryRow(ctx, `SELECT amount_kobo FROM salary_deposits WHERE id=$1`, depID).Scan(&amt); err != nil || amt != 5000 {
		t.Fatalf("deposit preserved amt=%d err=%v", amt, err)
	}
	var kid string
	if err := pool.Pool.QueryRow(ctx, `SELECT signature_kid FROM webhook_events WHERE event_id='evt-p18mig'`).Scan(&kid); err != nil || kid != "whk_test" {
		t.Fatalf("webhook history kid=%q err=%v", kid, err)
	}
	// New column exists, historical rows have NULL (never fabricated).
	var src *uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `SELECT source_webhook_event_id FROM salary_deposits WHERE id=$1`, depID).Scan(&src); err != nil {
		t.Fatal(err)
	}
	if src != nil {
		t.Fatal("historical deposit gained fabricated source webhook event")
	}
	// In-flight state preserved verbatim (no fabricated authority,
	// no released ambiguity, claims not resurrected or dropped).
	var istate, pstate string
	if err := pool.Pool.QueryRow(ctx, `SELECT state FROM payment_intents WHERE id=$1`, intentID).Scan(&istate); err != nil || istate != "unknown" {
		t.Fatalf("ambiguous intent preserved state=%q err=%v", istate, err)
	}
	if err := pool.Pool.QueryRow(ctx, `SELECT status FROM payouts WHERE id=$1`, payoutID).Scan(&pstate); err != nil || pstate != "pending" {
		t.Fatalf("pending payout preserved=%q err=%v", pstate, err)
	}
	var token int64
	var leaseFuture bool
	if err := pool.Pool.QueryRow(ctx, `SELECT fencing_token, lease_expires_at > now() FROM jobs WHERE id=$1`, jobID).Scan(&token, &leaseFuture); err != nil || token != 7 || !leaseFuture {
		t.Fatalf("in-flight claim preserved token=%d future=%v err=%v", token, leaseFuture, err)
	}
	var conflict bool
	if err := pool.Pool.QueryRow(ctx, `SELECT conflict_detected_at IS NOT NULL FROM webhook_events WHERE event_id='evt-p18mig-conflict'`).Scan(&conflict); err != nil || !conflict {
		t.Fatalf("webhook conflict preserved=%v err=%v", conflict, err)
	}
	var schedCount int
	if err := pool.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM salary_schedules WHERE user_id=$1 AND is_active`, uid).Scan(&schedCount); err != nil || schedCount != 1 {
		t.Fatalf("schedule preserved count=%d err=%v", schedCount, err)
	}
	// Profile posting works post-upgrade.
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO ledger_accounts (code, name, type, normal_side)
		VALUES ('ASSET:PAYSTACK_CLEARING','c','asset','debit') ON CONFLICT (code) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	var clearingID, walletAcct uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `SELECT id FROM ledger_accounts WHERE code='ASSET:PAYSTACK_CLEARING'`).Scan(&clearingID); err != nil {
		t.Fatal(err)
	}
	if err := pool.Pool.QueryRow(ctx, `SELECT id FROM ledger_accounts WHERE wallet_id=$1`, wid).Scan(&walletAcct); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `SELECT post_ledger_transaction($1,'deposit','post-upgrade',NULL,$2,$3,$4)`,
		"deposit:"+depID.String(), []uuid.UUID{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{5000, 5000}); err != nil {
		t.Fatalf("post-upgrade profile posting: %v", err)
	}
}

// §F: complete legitimate lifecycle under actual restricted roles —
// API app on paysplit_app, job runner on paysplit_worker.
func TestPhase18RestrictedLifecycle(t *testing.T) {
	ctx := context.Background()
	binDir := pgClientBinDir(t)
	root := t.TempDir()
	port := freeTCPPort(t)
	pgcfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).Database("postgres").Username("postgres").Password("postgres").
		RuntimePath(filepath.Join(root, "runtime")).DataPath(filepath.Join(root, "data")).
		CachePath(pgCachePathForVersion(filepath.Join(root, "cache"))).Logger(io.Discard)
	pg := embeddedpostgres.NewDatabase(pgcfg)
	if err := pg.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Stop() })
	dsn := pgcfg.GetConnectionURL()
	mdb, err := database.Open(ctx, dsn, 10, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mdb.Close)
	db := mdb
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatal(err)
	}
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
	if _, err := db.Pool.Exec(ctx, `REVOKE INSERT ON ledger_transactions, ledger_entries FROM paysplit_app, paysplit_worker`); err != nil {
		t.Fatal(err)
	}
	// Phase 20 fixture: genesis quarantine (migration 00031) cleared by the
	// owner/migrator path so the restricted lifecycle exercises normal
	// financial execution under paysplit_app/paysplit_worker.
	if _, err := db.Pool.Exec(ctx, `SELECT recovery_clear(0, $1, $2, $3)`,
		"phase18-restricted-lifecycle-fixture", uuid.New(), uuid.New()); err != nil {
		t.Fatalf("fixture clearance: %v", err)
	}
	mkDSN := func(user, pass string) string {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(user, pass)
		return u.String()
	}
	appDSN := mkDSN("paysplit_app", "app-test-secret")
	workerDSN := mkDSN("paysplit_worker", "worker-test-secret")

	ps := newFakePaystack(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	appCtx, appCancel := context.WithCancel(ctx)
	defer appCancel()
	appCfg := testConfig(appDSN, ps.server.URL, "http://127.0.0.1:1", "http://127.0.0.1:1")
	appCfg.MonnifyEnabled, appCfg.BytidEnabled = false, false
	apiApp, err := app.New(appCtx, appCfg, log)
	if err != nil {
		t.Fatalf("build restricted API app: %v", err)
	}
	defer apiApp.Close()
	srv := httptest.NewServer(apiApp.Router)
	defer srv.Close()

	workerCtx, workerCancel := context.WithCancel(ctx)
	defer workerCancel()
	workerCfg := testConfig(workerDSN, ps.server.URL, "http://127.0.0.1:1", "http://127.0.0.1:1")
	workerCfg.MonnifyEnabled, workerCfg.BytidEnabled = false, false
	workerApp, err := app.New(workerCtx, workerCfg, log)
	if err != nil {
		t.Fatalf("build restricted worker app: %v", err)
	}
	defer workerApp.Close()
	runner := workerApp.NewRunner()

	do := func(method, path, token string, body any) (int, map[string]any) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rdr)
		if body != nil {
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
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}

	// 1. Registration + authentication under paysplit_app.
	code, reg := do("POST", "/v1/auth/register", "", map[string]any{
		"email": "p18-life@example.com", "password": "correct-horse-battery-staple", "first_name": "P18", "last_name": "Life",
	})
	if code != 201 && code != 200 {
		t.Fatalf("register code=%d body=%v", code, reg)
	}
	code, login := do("POST", "/v1/auth/login", "", map[string]any{
		"email": "p18-life@example.com", "password": "correct-horse-battery-staple",
	})
	if code != 200 {
		t.Fatalf("login code=%d body=%v", code, login)
	}
	token := ""
	if d, ok := login["data"].(map[string]any); ok {
		token, _ = d["access_token"].(string)
	}
	if token == "" {
		t.Fatalf("no access token: %v", login)
	}
	var uid uuid.UUID
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM users WHERE email='p18-life@example.com'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	// Fixtures (owner): tier 3 + dedicated collection account row.
	if _, err := db.Pool.Exec(ctx, `UPDATE users SET kyc_tier=3 WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	acct := "9912345678"
	if _, err := db.Pool.Exec(ctx, `INSERT INTO virtual_accounts (user_id, provider, customer_code, account_number, account_name, bank_name, status) VALUES ($1,'paystack','CUS_test',$2,'PAYSPLIT/TEST','Test Bank','active')`, uid, acct); err != nil {
		t.Fatal(err)
	}
	// 2. Beneficiary + split rule via API (fake provider recipient).
	code, ben := do("POST", "/v1/beneficiaries", token, map[string]any{
		"name": "Mother", "bank_code": "058", "bank_name": "Test Bank", "account_number": "0123456789",
	})
	if code != 201 && code != 200 {
		t.Fatalf("beneficiary code=%d %v", code, ben)
	}
	benID := ben["data"].(map[string]any)["id"].(string)
	code, _ = do("POST", "/v1/split-rules", token, map[string]any{
		"name": "Mother", "type": "fixed", "amount_kobo": 100_000, "beneficiary_id": benID,
	})
	if code != 201 && code != 200 {
		t.Fatalf("rule code=%d", code)
	}
	// 3. Synthetic deposit webhook ingestion (app role), worker-role processing.
	ps.seedCollectionTransaction("p18-life-ref", 500_000, acct)
	payload := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 31313, "reference": "p18-life-ref", "amount": 500_000, "status": "success",
			"paid_at":       time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": "p18-life@example.com", "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
		},
	}
	raw, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", srv.URL+"/v1/webhooks/paystack", bytes.NewReader(raw))
	req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, appCfg.PaystackSecretKey))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("webhook ingest code=%d", resp.StatusCode)
	}
	// Confirm deposit as salary via API if classified awaiting confirmation:
	// drain worker jobs first (classify), then confirm, then drain again.
	drain := func(max int) {
		for i := 0; i < max; i++ {
			worked, err := runner.RunOnce(ctx)
			if err != nil {
				t.Fatalf("worker job %d: %v", i, err)
			}
			if !worked {
				return
			}
		}
	}
	drain(30)
	var depID string
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM salary_deposits WHERE provider_reference='p18-life-ref'`).Scan(&depID); err != nil {
		t.Fatalf("deposit not recorded under restricted roles: %v", err)
	}
	// Confirm salary through the service (worker-role tx), mirroring
	// the owner-confirmation flow: unconfirmed -> identified bucket.
	if err := workerApp.DB.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return workerApp.SalaryID.ConfirmSalary(ctx, tx, uid, uuid.MustParse(depID), salaryid.ConfirmOptions{})
	}); err != nil {
		t.Fatalf("confirm salary (worker role): %v", err)
	}
	// Re-enqueue deposit processing if it was held (classify confirm re-drive is
	// the salaryid flow; direct enqueue mirrors it under worker role).
	if _, err := db.Pool.Exec(ctx, `INSERT INTO jobs (type, payload, run_at) SELECT 'process_salary_deposit', jsonb_build_object('deposit_id', $1::text), now()
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='process_salary_deposit' AND status IN ('queued','running') AND payload->>'deposit_id'=$1::text)`, depID); err != nil {
		t.Fatal(err)
	}
	drain(50)
	var payoutStatus string
	err = db.Pool.QueryRow(ctx, `SELECT status FROM payouts ORDER BY created_at DESC LIMIT 1`).Scan(&payoutStatus)
	if err != nil || payoutStatus != "success" {
		t.Fatalf("restricted lifecycle payout status=%q err=%v (provider calls=%d)", payoutStatus, err, ps.transferCallCount())
	}
	if calls := ps.transferCallCount(); calls != 1 {
		t.Fatalf("provider calls=%d want 1", calls)
	}
	// Failure path under worker role: second deposit's payout is
	// rejected by the (mock) provider and the reservation is released.
	ps.seedCollectionTransaction("p18-life-ref2", 500_000, acct)
	payload2 := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 31314, "reference": "p18-life-ref2", "amount": 500_000, "status": "success",
			"paid_at":       time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": "p18-life@example.com", "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
		},
	}
	raw2, _ := json.Marshal(payload2)
	req2, _ := http.NewRequest("POST", srv.URL+"/v1/webhooks/paystack", bytes.NewReader(raw2))
	req2.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw2, appCfg.PaystackSecretKey))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	drain(30)
	var dep2ID string
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM salary_deposits WHERE provider_reference='p18-life-ref2'`).Scan(&dep2ID); err != nil {
		t.Fatal(err)
	}
	if err := workerApp.DB.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return workerApp.SalaryID.ConfirmSalary(ctx, tx, uid, uuid.MustParse(dep2ID), salaryid.ConfirmOptions{})
	}); err != nil {
		t.Fatalf("confirm salary 2 (worker role): %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO jobs (type, payload, run_at) SELECT 'process_salary_deposit', jsonb_build_object('deposit_id', $1::text), now()
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='process_salary_deposit' AND status IN ('queued','running') AND payload->>'deposit_id'=$1::text)`, dep2ID); err != nil {
		t.Fatal(err)
	}
	ps.failNextTransfer()
	drain(50)
	var payoutStatus2 string
	if err := db.Pool.QueryRow(ctx, `SELECT status FROM payouts WHERE reference LIKE '%p18-life-ref2%' OR id IN (SELECT id FROM payouts ORDER BY created_at DESC LIMIT 1) ORDER BY created_at DESC LIMIT 1`).Scan(&payoutStatus2); err != nil {
		t.Fatal(err)
	}
	// Latest payout is the second deposit's; provider rejection is terminal-failed.
	if err := db.Pool.QueryRow(ctx, `SELECT status FROM payouts ORDER BY created_at DESC LIMIT 1`).Scan(&payoutStatus2); err != nil {
		t.Fatal(err)
	}
	if payoutStatus2 != "failed" {
		t.Fatalf("second payout status=%q want failed (provider rejection under worker role)", payoutStatus2)
	}
	var collBal int64
	if err := db.Pool.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE user_id=$1 AND type='collection'`, uid).Scan(&collBal); err != nil {
		t.Fatal(err)
	}
	// 500k (dep1) - 100k (settled) + 500k (dep2) - 100k (failed, released) = 800k... release restores reserve: dep2 reserve debited then reversed on fail => available = 400k + 500k = 900k? Reserve debit reduces available to 800k, fail reversal credits back +100k => 900k. Wait dep1 remainder after settled payout: collection available 400k (500k credited -100k reserve; settle doesn't touch wallet projection). dep2 credit +500k => 900k; reserve -100k => 800k; fail release +100k => 900k.
	if collBal != 900_000 {
		t.Fatalf("collection after failed payout=%d want 900000 (reservation released)", collBal)
	}

	h := &harness{db: db, ctx: ctx, t: t}
	_ = h
	h.requireLedgerBalanced()
	// Invariant monitor over the restricted-role-produced state: clean.
	mon := integritymonitor.NewService(db, workerApp.SalaryID, "observe", log)
	res, err := mon.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.DriftCount != 0 {
		t.Fatalf("restricted lifecycle drift=%d checks=%v", res.DriftCount, res.Checks)
	}
}
