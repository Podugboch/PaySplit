package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestProcessCrashRecovery is a REAL process-level crash test (Phase 5/6
// completion §5), distinct from the persisted-state simulations in
// routing_test.go: it builds the actual `api` and `worker` binaries,
// runs them as OS subprocesses against a real PostgreSQL, and SIGKILLs
// the worker mid-transfer:
//
//	PAYSplit_PROCESS_CRASH_TEST=1 go test ./tests/ -run TestProcessCrashRecovery -v -count=1
//
// Scenario A (crash AFTER provider submission): the fake Paystack records
// the transfer then blocks; the worker is SIGKILLed; on restart the job
// is reclaimed after its lease and the payout is verified (never
// resubmitted) to exactly one settlement.
// Scenario B (crash around job claim): a second payout's worker is
// SIGKILLed as soon as its process_payout job is claimed; after restart
// the payout completes with exactly one provider submission in total.
// It is gated behind an env flag because it builds binaries and is
// Linux-oriented.
func TestProcessCrashRecovery(t *testing.T) {
	if os.Getenv("PAYSplit_PROCESS_CRASH_TEST") != "1" {
		t.Skip("set PAYSplit_PROCESS_CRASH_TEST=1 for the process-level crash test")
	}
	ctx := context.Background()
	dsn, pool, stopPG, err := testsupport.StartPostgresProcess()
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	defer stopPG()
	defer pool.Close()
	pgPool := pool.Pool
	// Phase 20 fixture: a freshly migrated DB starts quarantined (00031
	// genesis). Clear it via the owner/migrator path so the subprocess
	// worker exercises normal financial execution (quarantine behaviour
	// itself is covered by the Phase 20 tests).
	if _, err := pgPool.Exec(ctx, `SELECT recovery_clear(0, 'crash-test-fixture', gen_random_uuid(), gen_random_uuid())`); err != nil {
		t.Fatalf("clear genesis quarantine (fixture): %v", err)
	}

	binDir := t.TempDir()
	workDir := t.TempDir() // no .env here: subprocesses must not load the developer's real .env
	apiBin := filepath.Join(binDir, "paysplit-api")
	workerBin := filepath.Join(binDir, "paysplit-worker")
	for _, b := range []struct{ pkg, out string }{
		{"./cmd/api", apiBin}, {"./cmd/worker", workerBin},
	} {
		build := exec.CommandContext(ctx, "go", "build", "-o", b.out, b.pkg)
		build.Dir = repoRoot(t)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b.pkg, err, out)
		}
	}

	ps := newFakePaystack(t)
	bt := newFakeBytid(t)
	mn := newFakeMonnify(t)
	apiPort := freeTCPPort(t)
	env := subprocessEnv(dsn, apiPort, ps.server.URL, bt.server.URL, mn.server.URL)

	var apiProc *exec.Cmd
	startProc := func(name, bin string, extraEnv ...string) *exec.Cmd {
		cmd := exec.Command(bin)
		cmd.Dir = workDir
		e := append([]string{}, env...)
		e = append(e, extraEnv...)
		cmd.Env = e
		logFile, err := os.Create(filepath.Join(binDir, name+".log"))
		if err != nil {
			t.Fatalf("log file: %v", err)
		}
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			logFile.Close()
		})
		if err := cmd.Start(); err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
		t.Logf("%s pid=%d", name, cmd.Process.Pid)
		return cmd
	}
	apiProc = startProc("api", apiBin)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	waitHTTP(t, baseURL+"/healthz", 30*time.Second, binDir, "api")

	// --- Seed: user, tier, beneficiary, rule through the real API.
	email := "crash-process@example.com"
	token, userID := apiRegisterLogin(t, baseURL, email)
	if _, err := pgPool.Exec(ctx, `UPDATE users SET kyc_tier=3, kyc_status='verified' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	benResp := apiDo(t, baseURL, "POST", "/v1/beneficiaries", token, map[string]any{
		"name": "Mother", "bank_code": "058", "bank_name": "Test Bank", "account_number": "0123456789"}, http.StatusCreated)
	benID := benResp["data"].(map[string]any)["id"].(string)
	apiDo(t, baseURL, "POST", "/v1/split-rules", token, map[string]any{
		"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID}, http.StatusCreated)
	// Provision the collection account via the API (fake Paystack).
	vaResp := apiDo(t, baseURL, "POST", "/v1/payments/virtual-account", token, map[string]any{}, http.StatusCreated)
	acct := vaResp["data"].(map[string]any)["account_number"].(string)

	sendCrashDeposit := func(reference string, amount int64) {
		ps.seedCollectionTransaction(reference, amount, acct)
		payload := map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": time.Now().UnixNano(), "reference": reference, "amount": amount,
				"status": "success", "paid_at": time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": email, "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		}
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/webhooks/paystack", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, "sk_test_secret"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("deposit webhook: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("deposit webhook status %d", resp.StatusCode)
		}
	}

	// Phase 10C.3: deposits hold until the owner confirms them as salary.
	// Poll until the deposit row exists (worker webhook job), then confirm
	// via the real API (enqueues the distribution re-drive).
	confirmCrashDeposit := func(reference string) {
		deadline := time.Now().Add(30 * time.Second)
		var depID string
		for time.Now().Before(deadline) {
			if err := pgPool.QueryRow(ctx, `SELECT id::text FROM salary_deposits WHERE provider_reference=$1`, reference).Scan(&depID); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if depID == "" {
			t.Fatalf("deposit %s never recorded", reference)
		}
		apiDo(t, baseURL, "POST", "/v1/salary-deposits/"+depID+"/confirm-salary", token, map[string]any{}, http.StatusOK)
	}

	// --- Scenario A: SIGKILL after provider submission.
	ps.mu.Lock()
	gate := make(chan struct{})
	entered := make(chan struct{}, 4)
	ps.transferGate = gate
	ps.transferEntered = entered
	ps.mu.Unlock()
	sendCrashDeposit("crash_a_ref", 20_000_000)
	worker := startProc("worker-a1", workerBin)
	confirmCrashDeposit("crash_a_ref")
	select {
	case <-entered:
	case <-time.After(60 * time.Second):
		t.Fatalf("worker never reached provider transfer; logs in %s", binDir)
	}
	// The intent must be persisted as submitted before the network call.
	var intentState string
	if err := pgPool.QueryRow(ctx, `SELECT state FROM payment_intents ORDER BY created_at DESC LIMIT 1`).Scan(&intentState); err != nil {
		t.Fatalf("intent after submission: %v", err)
	}
	if intentState != "submitted" {
		t.Fatalf("intent state at kill = %q, want submitted", intentState)
	}
	if err := worker.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL worker: %v", err)
	}
	_ = worker.Wait()
	t.Log("worker SIGKILLed mid-transfer (scenario A)")
	close(gate)
	ps.mu.Lock()
	ps.transferGate = nil
	ps.transferEntered = nil
	ps.mu.Unlock()

	worker2 := startProc("worker-a2", workerBin)
	payoutA := waitPayoutStatus(t, pgPool, "success", 90*time.Second)
	if n := ps.transferCallCount(); n != 1 {
		t.Fatalf("scenario A provider submissions = %d, want exactly 1 (no resubmission after crash)", n)
	}
	assertSettledOnce(t, pgPool, payoutA)
	_ = worker2.Process.Signal(syscall.SIGTERM)
	_ = waitExit(worker2, 15*time.Second)

	// --- Scenario B: SIGKILL around job claim for a second payout.
	sendCrashDeposit("crash_b_ref", 20_000_000)
	worker3 := startProc("worker-b1", workerBin)
	confirmCrashDeposit("crash_b_ref")
	// Wait until the new process_payout job is claimed, then SIGKILL.
	deadline := time.Now().Add(60 * time.Second)
	killed := false
	for time.Now().Before(deadline) && !killed {
		var status string
		err := pgPool.QueryRow(ctx, `SELECT status FROM jobs WHERE type='process_payout' ORDER BY created_at DESC LIMIT 1`).Scan(&status)
		if err == nil && status == "running" {
			_ = worker3.Process.Kill()
			killed = true
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !killed {
		t.Fatalf("scenario B: payout job never claimed; logs in %s", binDir)
	}
	_ = worker3.Wait()
	t.Log("worker SIGKILLed at job claim (scenario B)")
	callsAtKill := ps.transferCallCount()
	worker4 := startProc("worker-b2", workerBin)
	defer func() { _ = worker4.Process.Signal(syscall.SIGTERM) }()
	// Find the second payout (the later one) and await its success.
	payoutB := waitSecondPayoutSuccess(t, pgPool, payoutA, 90*time.Second)
	// Exactly one provider submission per payout overall, regardless of
	// whether the kill landed before or after submission.
	if total := ps.transferCallCount(); total != 2 {
		t.Fatalf("scenario B total provider submissions = %d (at kill=%d), want exactly 2 overall", total, callsAtKill)
	}
	assertSettledOnce(t, pgPool, payoutB)
	res, err := ledger.NewService().Reconcile(ctx, pgPool)
	if err != nil || !res.Balanced {
		t.Fatalf("ledger unbalanced after crash recovery: %+v err=%v", res, err)
	}
	t.Logf("process crash recovery OK: payoutA=%s payoutB=%s paystackCalls=%d", payoutA, payoutB, ps.transferCallCount())
	_ = apiProc
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// tests/ is one level below the repository root.
	return filepath.Dir(wd)
}

func subprocessEnv(dsn string, apiPort int, psURL, btURL, mnURL string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"APP_ENV=test",
		"DATABASE_URL=" + dsn,
		"AUTO_MIGRATE=true",
		"HTTP_ADDR=" + fmt.Sprintf("127.0.0.1:%d", apiPort),
		"BASE_URL=http://127.0.0.1",
		"JWT_SECRET=" + strings.Repeat("j", 48),
		"JWT_ISSUER=paysplit",
		"JWT_AUDIENCE=paysplit-api",
		"REFRESH_TOKEN_PEPPER=test-refresh-pepper",
		"PASSWORD_MIN_LENGTH=10",
		"PAYMENT_PROVIDER=paystack",
		"PAYSTACK_SECRET_KEY=sk_test_secret",
		"PAYSTACK_BASE_URL=" + psURL,
		"PAYSTACK_WEBHOOK_SECRET=sk_test_secret",
		"PAYSTACK_PREFERRED_BANK=test-bank",
		"KYC_PROVIDER=bytid",
		"BYTID_API_KEY=uvk_test_secret",
		"BYTID_BASE_URL=" + btURL + "/v1",
		"BYTID_WEBHOOK_SECRET=bytid-webhook-secret",
		"EMAIL_PROVIDER=log",
		"EMAIL_FROM=PaySplit <no-reply@paysplit.local>",
		// Monnify credentials intentionally ABSENT: subprocesses run in a
		// temp dir without .env, so the developer's real credentials can
		// never leak into this test.
		"WORKER_CONCURRENCY=2",
		"WORKER_POLL_INTERVAL=100ms",
		"WORKER_LEASE_DURATION=3s",
		"WORKER_HEARTBEAT_INTERVAL=1s",
		"WORKER_DRAIN_TIMEOUT=30s",
		"JOB_MAX_ATTEMPTS=5",
		"SCHEDULER_INTERVAL=1h",
		"RECONCILIATION_INTERVAL=2s",
		"DEPOSIT_RECONCILE_INTERVAL=1h",
		"PROVIDER_HEALTH_INTERVAL=1h",
		"PROVIDER_REQUEST_TIMEOUT=30s",
		"ROUTING_AUTO_FAILOVER_ENABLED=false",
	}
}

func waitHTTP(t *testing.T, url string, timeout time.Duration, binDir, name string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url) //nolint:bodyclose
		if err == nil && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			return
		}
		if resp != nil {
			resp.Body.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	logs, _ := os.ReadFile(filepath.Join(binDir, name+".log"))
	t.Fatalf("%s never became healthy; log:\n%s", name, logs)
}

func apiDo(t *testing.T, base, method, path, token string, body any, want int) map[string]any {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, base+path, reader)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if path == "/v1/payments/virtual-account" {
		req.Header.Set("Idempotency-Key", "va-crash-"+uuid.NewString())
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.StatusCode, want, raw)
	}
	return out
}

func apiRegisterLogin(t *testing.T, base, email string) (string, string) {
	t.Helper()
	reg := apiDo(t, base, "POST", "/v1/auth/register", "", map[string]any{
		"email": email, "password": testPassword, "first_name": "Ada", "last_name": "Okafor"}, http.StatusCreated)
	userID := reg["data"].(map[string]any)["id"].(string)
	login := apiDo(t, base, "POST", "/v1/auth/login", "", map[string]any{
		"email": email, "password": testPassword}, http.StatusOK)
	return login["data"].(map[string]any)["access_token"].(string), userID
}

func waitPayoutStatus(t *testing.T, pool *pgxpool.Pool, status string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var id, st string
		err := pool.QueryRow(context.Background(), `SELECT id::text, status FROM payouts ORDER BY created_at DESC LIMIT 1`).Scan(&id, &st)
		if err == nil && st == status {
			return id
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("payout never reached %q", status)
	return ""
}

func waitSecondPayoutSuccess(t *testing.T, pool *pgxpool.Pool, first string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var id, st string
		err := pool.QueryRow(context.Background(), `SELECT id::text, status FROM payouts WHERE id::text <> $1 ORDER BY created_at DESC LIMIT 1`, first).Scan(&id, &st)
		if err == nil && st == "success" {
			return id
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("second payout never succeeded")
	return ""
}

func assertSettledOnce(t *testing.T, pool *pgxpool.Pool, payoutID string) {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM ledger_transactions WHERE reference=$1`, "payout_settle:"+payoutID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("payout %s settlements = %d, want exactly 1", payoutID, n)
	}
}

func waitExit(cmd *exec.Cmd, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return fmt.Errorf("process did not exit within %s", timeout)
	}
}
