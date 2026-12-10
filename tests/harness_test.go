package tests

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/notification"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	sharedDSN string
	sharedDB  *database.DB
)

func TestMain(m *testing.M) {
	dsn, db, stop, err := testsupport.StartPostgresProcess()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start postgres:", err)
		os.Exit(1)
	}
	sharedDSN, sharedDB = dsn, db
	code := m.Run()
	db.Close()
	stop()
	os.Exit(code)
}

type harness struct {
	t        *testing.T
	app      *app.App
	server   *httptest.Server
	db       *database.DB
	cfg      *config.Config
	runner   *worker.Runner
	paystack *fakePaystack
	monnify  *fakeMonnify
	bytid    *fakeBytid
	ctx      context.Context
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	testsupport.ResetDB(t, sharedDB)
	ps := newFakePaystack(t)
	bt := newFakeBytid(t)
	mn := newFakeMonnify(t)
	cfg := testConfig(sharedDSN, ps.server.URL, bt.server.URL, mn.server.URL)
	ctx, cancel := context.WithCancel(context.Background())
	ctx = worker.ContextWithInternalOrigin(ctx, "test-harness")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		cancel()
		t.Fatalf("build app: %v", err)
	}
	srv := httptest.NewServer(a.Router)
	h := &harness{t: t, app: a, server: srv, db: sharedDB, cfg: cfg, runner: a.NewRunner(), paystack: ps, bytid: bt, monnify: mn, ctx: ctx}
	t.Cleanup(func() {
		srv.Close()
		cancel()
		a.Close()
	})
	return h
}

// pgCacheDir points embedded-postgres at the home-extracted binary cache
// when present (offline environments), else a per-test cache dir.
func pgCacheDir(root string) string {
	home, _ := os.UserHomeDir()
	cand := filepath.Join(home, "work/.pgbin/cache")
	if _, err := os.Stat(filepath.Join(cand, "embedded-postgres-binaries-linux-amd64-18.3.0.txz")); err == nil {
		return cand
	}
	return filepath.Join(root, "cache")
}

func pgCachePathForVersion(fallback string) string {
	home, _ := os.UserHomeDir()
	cand := filepath.Join(home, "work/.pgbin/cache")
	if _, err := os.Stat(filepath.Join(cand, "embedded-postgres-binaries-linux-amd64-18.3.0.txz")); err == nil {
		return cand
	}
	return fallback
}

func testConfig(dsn, paystackURL, bytidURL, monnifyURL string) *config.Config {
	return &config.Config{
		Env: "test", AppName: "PaySplit Test", BaseURL: "http://localhost",
		HTTPAddr: ":0", ShutdownTimeout: time.Second,
		DatabaseURL: dsn, DBMaxConns: 10, DBMinConns: 1, AutoMigrate: false,
		RequestTimeout: 10 * time.Second,
		JWTSecret:      strings.Repeat("j", 48), JWTIssuer: "paysplit", JWTAudience: "paysplit-api",
		AccessTTL: 15 * time.Minute, RefreshTTL: time.Hour, RefreshPepper: "test-refresh-pepper",
		// Phase 12 synthetic field-encryption keyring (test-only material).
		DataEncryptionKeys: "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", DataEncryptionCurrentKID: "v1",
		PasswordMinLength: 10, EmailVerificationRequired: false,
		PaymentProvider: "paystack",
		PaystackEnabled: true, PaystackSecretKey: "sk_test_secret", PaystackBaseURL: paystackURL,
		PaystackWebhookSecret: "sk_test_secret", PaystackPreferredBank: "test-bank",
		// Monnify is registered as the secondary provider (no failover); its
		// base URL is never called unless a test explicitly exercises it.
		MonnifyEnabled: true, MonnifyAPIKey: "test-key", MonnifySecretKey: "test-secret",
		// The fake Monnify has no MFA step; production default is true
		// (see config.Load), tests model an MFA-disabled account.
		MonnifyMFAEnabled: false,
		// Dedicated KYC identity HMAC key (test-only material).
		SalarySenderHMACKey:         "test-salary-sender-hmac-key-0123456789ab",
		KYCIdentityHMACKey:          "test-kyc-identity-hmac-key-0123456789abcdef",
		KYCIdentityHMACKeyVersion:   "v1",
		KYCIdentityHMACPreviousKeys: "v0:test-kyc-identity-hmac-old-key-0123456789ab",
		MonnifyContractCode:         "test-contract", MonnifyBaseURL: monnifyURL,
		MonnifySourceAccount: "0099887766",
		KYCProvider:          "bytid", BytidEnabled: true, BytidAPIKey: "uvk_test_secret", BytidBaseURL: bytidURL + "/v1",
		BytidWebhookSecret: "bytid-webhook-secret",
		EmailProvider:      "log", EmailFrom: "PaySplit <test@paysplit.local>",
		CORSAllowedOrigins: []string{"http://localhost:3000"},
		RateLimitRPS:       1000, RateLimitBurst: 1000,
		WorkerConcurrency: 4, WorkerPollInterval: 5 * time.Millisecond, JobMaxAttempts: 3,
		SchedulerInterval: time.Minute, ReconciliationInterval: time.Minute,
		TierLimits: [4]config.TierLimit{
			{},
			{PayoutPerTransactionKobo: 1_000_000_000, PayoutDailyKobo: 10_000_000_000, DepositDailyKobo: 10_000_000_000},
			{PayoutPerTransactionKobo: 10_000_000_000, PayoutDailyKobo: 100_000_000_000, DepositDailyKobo: 100_000_000_000},
			{PayoutPerTransactionKobo: 100_000_000_000, PayoutDailyKobo: 1_000_000_000_000, DepositDailyKobo: 1_000_000_000_000},
		},
	}
}

// latestAuthToken decrypts the newest one-time token persisted (encrypted)
// for the given notification type. Also asserts the plaintext token never
// appears in the stored body (Phase 11 outbox hardening).
func (h *harness) latestAuthToken(typ string) string {
	h.t.Helper()
	var ct *string
	var recipient, subject string
	var notifID uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT token_ciphertext, recipient, subject, id FROM notifications WHERE type = $1 ORDER BY created_at DESC LIMIT 1`, typ).Scan(&ct, &recipient, &subject, &notifID); err != nil {
		h.t.Fatalf("read %s ciphertext: %v", typ, err)
	}
	if ct == nil || *ct == "" {
		h.t.Fatalf("no token ciphertext for %s (body must not carry plaintext tokens)", typ)
	}
	tok, err := notification.DecryptTokenAny(h.cfg.RefreshPepper, notifID.String(), typ, recipient, subject, "token_ciphertext", *ct)
	if err != nil {
		h.t.Fatalf("decrypt %s token: %v", typ, err)
	}
	var body string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT body FROM notifications WHERE type = $1 ORDER BY created_at DESC LIMIT 1`, typ).Scan(&body); err != nil {
		h.t.Fatal(err)
	}
	if strings.Contains(body, tok) {
		h.t.Fatalf("plaintext token persisted in notification body for %s", typ)
	}
	return tok
}

// do performs an API request and decodes a JSON object response.
func (h *harness) do(method, path string, body any, token string, headers map[string]string) (int, map[string]any, http.Header) {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			h.t.Fatalf("marshal request: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(h.ctx, method, h.server.URL+path, reader)
	if err != nil {
		h.t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			h.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode, out, resp.Header
}

func (h *harness) expect(method, path string, body any, token string, wantStatus int) map[string]any {
	h.t.Helper()
	status, resp, _ := h.do(method, path, body, token, nil)
	if status != wantStatus {
		h.t.Fatalf("%s %s: status %d, want %d: %v", method, path, status, wantStatus, resp)
	}
	return resp
}

const testPassword = "correct-horse-battery"

// register creates a user and returns the user object.
func (h *harness) register(email string) map[string]any {
	h.t.Helper()
	resp := h.expect("POST", "/v1/auth/register", map[string]any{
		"email": email, "password": testPassword, "first_name": "Ada", "last_name": "Okafor",
		"phone": "+2348012345678",
	}, "", http.StatusCreated)
	return resp["data"].(map[string]any)
}

// login returns access and refresh tokens.
func (h *harness) login(email string) (string, string) {
	h.t.Helper()
	resp := h.expect("POST", "/v1/auth/login", map[string]any{"email": email, "password": testPassword}, "", http.StatusOK)
	data := resp["data"].(map[string]any)
	return data["access_token"].(string), data["refresh_token"].(string)
}

func (h *harness) registerAndLogin(email string) (token, refresh, userID string) {
	h.t.Helper()
	u := h.register(email)
	access, ref := h.login(email)
	return access, ref, u["id"].(string)
}

func (h *harness) setTier(userID string, tier int) {
	h.t.Helper()
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET kyc_tier = $2, kyc_status = 'verified' WHERE id = $1`, userID, tier); err != nil {
		h.t.Fatalf("set kyc tier: %v", err)
	}
}

func (h *harness) createBeneficiary(token string) string {
	h.t.Helper()
	resp := h.expect("POST", "/v1/beneficiaries", map[string]any{
		"name": "Mother", "bank_code": "058", "bank_name": "Test Bank", "account_number": "0123456789",
	}, token, http.StatusCreated)
	return resp["data"].(map[string]any)["id"].(string)
}

func (h *harness) createRule(token string, body map[string]any) map[string]any {
	h.t.Helper()
	resp := h.expect("POST", "/v1/split-rules", body, token, http.StatusCreated)
	return resp["data"].(map[string]any)
}

// sendDeposit sends a signed Paystack charge.success webhook for a genuine
// dedicated-account transfer. It ensures the user owns a collection account and
// seeds the provider's verification view so strict attribution succeeds.
func (h *harness) sendDeposit(reference string, amountKobo int64, email string) {
	h.t.Helper()
	account := h.ensureCollectionAccount(email)
	h.paystack.seedCollectionTransaction(reference, amountKobo, account)
	payload := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			// Stable id/paid_at: provider redeliveries are exact resends.
			"id": 424242, "reference": reference, "amount": amountKobo,
			"status": "success", "paid_at": "2024-01-01T00:00:00Z",
			"customer":      map[string]any{"email": email, "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": account},
		},
	}
	h.sendWebhook(payload)
}

// ensureCollectionAccount returns the user's dedicated account number,
// inserting a provider-issued account row directly when tests did not
// provision one through the API.
func (h *harness) ensureCollectionAccount(email string) string {
	h.t.Helper()
	var userID, account string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM users WHERE email = $1`, email).Scan(&userID); err != nil {
		h.t.Fatalf("ensure collection account: %v", err)
	}
	err := h.db.Pool.QueryRow(h.ctx, `SELECT account_number FROM virtual_accounts
		WHERE user_id = $1 AND status = 'active' LIMIT 1`, userID).Scan(&account)
	if err == nil {
		return account
	}
	// Deterministic and unique per user so account-number attribution is
	// unambiguous within a test database.
	sum := sha256.Sum256([]byte(userID))
	account = fmt.Sprintf("99%08d", binary.BigEndian.Uint32(sum[:4])%100000000)
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO virtual_accounts
		(user_id, provider, customer_code, account_number, account_name, bank_name, status)
		VALUES ($1, 'paystack', 'CUS_test', $2, 'PAYSPLIT/TEST', 'Test Bank', 'active')`, userID, account); err != nil {
		h.t.Fatalf("insert collection account: %v", err)
	}
	return account
}

// sendWebhook signs and posts a Paystack event.
func (h *harness) sendWebhook(payload map[string]any) {
	h.t.Helper()
	raw, _ := json.Marshal(payload)
	sig := paystack.SignWebhook(raw, h.cfg.PaystackWebhookSecret)
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Paystack-Signature", sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("send webhook: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		h.t.Fatalf("webhook status %d: %s", resp.StatusCode, body)
	}
}

// confirmAwaitingDeposits Route-B confirms every awaiting/pending
// deposit for the user via the salaryid service (Phase 10C.3 test
// setups that represent an owner who confirmed their salary). Errors
// for already-distributed deposits are ignored (legacy races).
func (h *harness) confirmAwaitingDeposits(userID string) {
	h.t.Helper()
	uid, err := uuid.Parse(userID)
	if err != nil {
		h.t.Fatalf("confirmAwaitingDeposits: %v", err)
	}
	rows, err := h.db.Pool.Query(h.ctx, `SELECT id FROM salary_deposits
		WHERE user_id = $1 AND classification_status IN ('pending_evidence','awaiting_confirmation')`, uid)
	if err != nil {
		h.t.Fatalf("confirmAwaitingDeposits query: %v", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			h.t.Fatalf("confirmAwaitingDeposits scan: %v", err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		_ = h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return h.app.SalaryID.ConfirmSalary(h.ctx, tx, uid, id, salaryid.ConfirmOptions{})
		})
	}
}

// recordAndConfirmDeposit runs jobs until the deposit exists, then
// owner-confirms it (before the deposit-processing job distributes it).
func (h *harness) recordAndConfirmDeposit(userID, ref string) {
	h.t.Helper()
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference=$1`, ref) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			h.t.Fatalf("recordAndConfirmDeposit job %d: %v", i, err)
		}
	}
	h.confirmAwaitingDeposits(userID)
}

// drainJobs runs queued jobs until none remain.
func (h *harness) drainJobs() {
	h.t.Helper()
	for i := 0; i < 100; i++ {
		worked, err := h.runner.RunOnce(h.ctx)
		if err != nil {
			h.t.Fatalf("job failed: %v", err)
		}
		if !worked {
			return
		}
	}
	h.t.Fatal("jobs did not drain")
}

func (h *harness) depositID(reference string) string {
	h.t.Helper()
	var id string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM salary_deposits WHERE provider_reference = $1`, reference).Scan(&id); err != nil {
		h.t.Fatalf("deposit %s: %v", reference, err)
	}
	return id
}

func (h *harness) requireLedgerBalanced() {
	h.t.Helper()
	res, err := ledger.NewService().Reconcile(h.ctx, h.db.Pool)
	if err != nil {
		h.t.Fatalf("reconcile: %v", err)
	}
	if !res.Balanced {
		h.t.Fatalf("ledger not balanced: %+v", res.Drifts)
	}
}

func (h *harness) count(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.Pool.QueryRow(h.ctx, query, args...).Scan(&n); err != nil {
		h.t.Fatalf("count: %v", err)
	}
	return n
}

// collectionCustomerCode provisions (if needed) and returns the Paystack
// customer code stored on the user's active salary collection account.
func (h *harness) collectionCustomerCode(token, userID string) string {
	h.t.Helper()
	// Test precondition: collection provisioning now requires ownership
	// evidence (tier >= 2). Simulate the verified state directly.
	h.setTier(userID, 2)
	status, _, _ := h.do("POST", "/v1/payments/virtual-account", map[string]any{}, token,
		map[string]string{"Idempotency-Key": "va-" + userID})
	if status != http.StatusCreated {
		h.t.Fatalf("provision virtual account: status %d", status)
	}
	var code string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT customer_code FROM virtual_accounts
		WHERE user_id = $1 AND status = 'active' LIMIT 1`, userID).Scan(&code); err != nil {
		h.t.Fatalf("collection customer code: %v", err)
	}
	return code
}

// fakeMonnify emulates the documented Monnify endpoints used by PaySplit.
type fakeMonnify struct {
	server        *httptest.Server
	mu            sync.Mutex
	txs           map[string]map[string]any
	transfers     map[string]map[string]any
	transferCalls int
	failNext      bool
	failAlways    bool
	lastKeys      []string
	// pendingAuthNext makes the next transfer report PENDING_AUTHORIZATION (MFA).
	pendingAuthNext bool
	// Reserved-account provisioning records (F1 E2E). Only the identity
	// TYPE is recorded — never the number itself.
	reservedAccounts     map[string]map[string]any
	reservedCreates      int
	lastIdentityType     string
	lastIdentityLen      int
	reservedDropNext     bool // next create drops the connection after recording (ambiguous recovery)
	failValidate         bool // name enquiry fails (F2 negative mapping test)
	bankResolveResponder string
	// walletAvailableKobo is the fake disbursement wallet balance (0 = empty).
	walletAvailableKobo int64
}

func newFakeMonnify(t *testing.T) *fakeMonnify {
	f := &fakeMonnify{txs: map[string]map[string]any{}, transfers: map[string]map[string]any{},
		reservedAccounts: map[string]map[string]any{}}
	mux := http.NewServeMux()
	writeEnv := func(w http.ResponseWriter, body any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"requestSuccessful": true, "responseMessage": "ok",
			"responseCode": "0", "responseBody": body})
	}
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, map[string]any{"accessToken": "fake-token", "expiresIn": 3600})
	})
	mux.HandleFunc("/api/v1/banks", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, []map[string]any{{"name": "Test Bank", "code": "058"}})
	})
	mux.HandleFunc("/api/v2/disbursements/wallet-balance", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		avail := f.walletAvailableKobo
		f.mu.Unlock()
		writeEnv(w, map[string]any{"availableBalance": float64(avail) / 100.0, "ledgerBalance": float64(avail) / 100.0,
			"accountNumber": r.URL.Query().Get("accountNumber"), "currency": "NGN"})
	})
	mux.HandleFunc("/api/v2/bank-transfer/reserved-accounts", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		ref, _ := body["accountReference"].(string)
		f.mu.Lock()
		f.reservedCreates++
		if v, ok := body["bvn"].(string); ok {
			f.lastIdentityType = "bvn"
			f.lastIdentityLen = len(v)
		} else if v, ok := body["nin"].(string); ok {
			f.lastIdentityType = "nin"
			f.lastIdentityLen = len(v)
		}
		acct := map[string]any{
			"accountReference": ref, "accountName": body["accountName"], "currencyCode": "NGN",
			"status": "ACTIVE", "customerEmail": body["customerEmail"],
			"accounts": []map[string]any{{"accountName": body["accountName"], "accountNumber": "8888888888",
				"bankName": "Test Bank", "bankCode": "058"}},
		}
		f.reservedAccounts[ref] = acct
		drop := f.reservedDropNext
		f.reservedDropNext = false
		f.mu.Unlock()
		if drop {
			dropConnection(w)
			return
		}
		writeEnv(w, acct)
	})
	mux.HandleFunc("/api/v2/bank-transfer/reserved-accounts/", func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimPrefix(r.URL.Path, "/api/v2/bank-transfer/reserved-accounts/")
		f.mu.Lock()
		acct, ok := f.reservedAccounts[ref]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"requestSuccessful":false,"responseMessage":"not found"}`))
			return
		}
		writeEnv(w, acct)
	})
	mux.HandleFunc("/api/v1/bank-transfer/reserved-accounts/transactions", func(w http.ResponseWriter, r *http.Request) {
		acctRef := r.URL.Query().Get("accountReference")
		f.mu.Lock()
		var content []map[string]any
		for _, tx := range f.txs {
			if prod, ok := tx["product"].(map[string]any); ok && prod["reference"] == acctRef {
				content = append(content, tx)
			}
		}
		f.mu.Unlock()
		if content == nil {
			content = []map[string]any{}
		}
		writeEnv(w, map[string]any{"content": content})
	})
	mux.HandleFunc("/api/v2/disbursements/account/validate", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		failV := f.failValidate
		f.mu.Unlock()
		if failV {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"requestSuccessful":false,"responseMessage":"Invalid account details supplied","responseCode":"404"}`))
			return
		}
		writeEnv(w, map[string]any{"accountNumber": r.URL.Query().Get("accountNumber"),
			"accountName": "JOHN DOE", "bankCode": r.URL.Query().Get("bankCode")})
	})
	mux.HandleFunc("/api/v2/disbursements/single", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.transferCalls++
		status := "SUCCESS"
		if f.failAlways || f.failNext {
			status = "FAILED"
			f.failNext = false
		}
		if f.pendingAuthNext {
			status = "PENDING_AUTHORIZATION"
			f.pendingAuthNext = false
		}
		ref, _ := req["reference"].(string)
		keys := make([]string, 0, len(req))
		for k := range req {
			keys = append(keys, k)
		}
		f.lastKeys = keys
		amount := json.Number("0")
		if a, ok := req["amount"].(float64); ok {
			amount = json.Number(fmt.Sprintf("%v", a))
		}
		f.transfers[ref] = map[string]any{"reference": ref, "status": status,
			"transactionReference": "MNFYTRF-" + ref, "amount": amount}
		rec := f.transfers[ref]
		f.mu.Unlock()
		writeEnv(w, rec)
	})
	mux.HandleFunc("/api/v2/disbursements/single/summary", func(w http.ResponseWriter, r *http.Request) {
		ref := r.URL.Query().Get("reference")
		f.mu.Lock()
		tx, ok := f.transfers[ref]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"requestSuccessful":false,"responseMessage":"not found"}`))
			return
		}
		writeEnv(w, tx)
	})
	mux.HandleFunc("/api/v2/merchant/transactions/query", func(w http.ResponseWriter, r *http.Request) {
		ref := r.URL.Query().Get("paymentReference")
		f.mu.Lock()
		tx, ok := f.txs[ref]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"requestSuccessful":false,"responseMessage":"not found"}`))
			return
		}
		writeEnv(w, tx)
	})
	mux.HandleFunc("/api/v2/transactions/", func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimPrefix(r.URL.Path, "/api/v2/transactions/")
		f.mu.Lock()
		tx, ok := f.txs[ref]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeEnv(w, tx)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// pendingAuthorizationNext makes the next transfer report
// PENDING_AUTHORIZATION (Monnify MFA), which must stay processing and
// never fail over or settle (F3 regression).
func (f *fakeMonnify) pendingAuthorizationNext() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pendingAuthNext = true
}

func (f *fakeMonnify) reservedCreateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reservedCreates
}

func (f *fakeMonnify) lastIdentity() (string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastIdentityType, f.lastIdentityLen
}

// dropNextReservedCreate makes the next reserved-account creation record
// the account then drop the connection (ambiguous provisioning, F1).
func (f *fakeMonnify) dropNextReservedCreate() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reservedDropNext = true
}

func (f *fakeMonnify) setFailValidate(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failValidate = v
}

func (f *fakeMonnify) failNextTransfer() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext = true
}

func (f *fakeMonnify) transferCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.transferCalls
}

func (f *fakeMonnify) lastTransferKeys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lastKeys...)
}

// seedTransaction stores a verification response for a payment reference.
func (f *fakeMonnify) seedTransaction(paymentReference, accountReference string, amountKobo int64, status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.txs[paymentReference] = map[string]any{
		"paymentReference": paymentReference, "transactionReference": "MNFY-" + paymentReference,
		"amountPaid": fmt.Sprintf("%d.%02d", amountKobo/100, amountKobo%100), "paymentStatus": status,
		"currency": "NGN", "paymentMethod": "ACCOUNT_TRANSFER",
		"product":  map[string]any{"type": "RESERVED_ACCOUNT", "reference": accountReference},
		"customer": map[string]any{"email": "customer@example.com"},
	}
}

// fakePaystack emulates the Paystack endpoints PaySplit uses.
type fakePaystack struct {
	server          *httptest.Server
	mu              sync.Mutex
	statuses        map[string]string
	transactions    map[string]map[string]any
	failNext        bool
	failAlways      bool
	dropTransfer    bool
	dropVerify      bool
	dropVerifyTimes int
	failVerify      bool // collection-transaction verification outage (reversal monitoring)
	transferCalls   int
	// F3 regression hooks: nextStatusOverride forces the next transfer's
	// reported status; envelopeFailNext answers HTTP 200 status:false.
	nextStatusOverride string
	envelopeFailNext   bool
	envelopeFailMsg    string
	// transferGate, when set, blocks the transfer handler after recording
	// the transfer until the channel is closed, then drops the connection.
	// Used by process-crash tests to kill a real worker mid-submission.
	transferGate    chan struct{}
	transferEntered chan struct{}
	// verifyGate blocks transaction verification until closed
	// (Phase 18 conflict-during-verification deterministic test).
	verifyGate    chan struct{}
	verifyEntered chan struct{}
}

func newFakePaystack(t *testing.T) *fakePaystack {
	f := &fakePaystack{statuses: map[string]string{}, transactions: map[string]map[string]any{}}
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok", "data": data})
	}
	mux.HandleFunc("/balance", func(w http.ResponseWriter, r *http.Request) {
		write(w, []map[string]any{{"currency": "NGN", "balance": 100_000_000_000}})
	})
	mux.HandleFunc("/bank", func(w http.ResponseWriter, r *http.Request) {
		write(w, []map[string]any{{"name": "Test Bank", "code": "058", "slug": "test-bank", "country": "Nigeria"}})
	})
	mux.HandleFunc("/bank/resolve", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("account_number") == "" || r.URL.Query().Get("bank_code") == "" {
			http.Error(w, `{"status":false,"message":"missing fields"}`, http.StatusUnprocessableEntity)
			return
		}
		write(w, map[string]any{"account_number": r.URL.Query().Get("account_number"), "account_name": "JOHN DOE"})
	})
	mux.HandleFunc("/transferrecipient", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		write(w, map[string]any{
			"id": 1, "recipient_code": "RCP_test_1", "name": req["name"], "type": "nuban",
			"details": map[string]any{"account_number": req["account_number"], "bank_code": req["bank_code"], "bank_name": "Test Bank"},
		})
	})
	mux.HandleFunc("/customer", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"id": 1, "customer_code": "CUS_test_1", "email": "customer@example.com"})
	})
	mux.HandleFunc("/dedicated_account", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{
			"id": 1, "account_number": "9999999999", "account_name": "PAYSPLIT/ADA",
			"bank_name": "Test Bank", "customer_code": "CUS_test_1", "active": true,
		})
	})
	mux.HandleFunc("/transfer", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Reference string `json:"reference"`
			Amount    string `json:"amount"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.transferCalls++
		if f.envelopeFailNext {
			f.envelopeFailNext = false
			msg := f.envelopeFailMsg
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": false, "message": msg})
			return
		}
		status := "success"
		if f.failNext {
			status = "failed"
			f.failNext = false
		}
		if f.nextStatusOverride != "" {
			status = f.nextStatusOverride
			f.nextStatusOverride = ""
		}
		if f.failAlways {
			status = "failed"
		}
		f.statuses[req.Reference] = status
		drop := f.dropTransfer
		f.dropTransfer = false
		gate := f.transferGate
		entered := f.transferEntered
		f.mu.Unlock()
		if gate != nil {
			// Process-crash test hook: signal, block until released, then
			// drop the connection (the worker process is dead by then).
			if entered != nil {
				select {
				case entered <- struct{}{}:
				default:
				}
			}
			<-gate
			dropConnection(w)
			return
		}
		if drop {
			// The provider executed the transfer but the client never sees a
			// response: the classic ambiguous-outcome scenario.
			dropConnection(w)
			return
		}
		amount, _ := strconv.ParseInt(req.Amount, 10, 64)
		write(w, map[string]any{
			"id": 1, "transfer_code": "TRF_test_1", "reference": req.Reference,
			"amount": amount, "status": status, "reason": "test payout",
		})
	})
	mux.HandleFunc("/transfer/verify/", func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimPrefix(r.URL.Path, "/transfer/verify/")
		f.mu.Lock()
		drop := f.dropVerify
		f.dropVerify = false
		if f.dropVerifyTimes > 0 {
			f.dropVerifyTimes--
			drop = true
		}
		status, ok := f.statuses[ref]
		f.mu.Unlock()
		if drop {
			dropConnection(w)
			return
		}
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": false, "message": "not found"})
			return
		}
		write(w, map[string]any{"id": 1, "transfer_code": "TRF_test_1", "reference": ref, "status": status})
	})
	mux.HandleFunc("/transaction", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		list := make([]map[string]any, 0, len(f.transactions))
		for _, tx := range f.transactions {
			list = append(list, tx)
		}
		f.mu.Unlock()
		write(w, list)
	})
	mux.HandleFunc("/transaction/verify/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		gate, entered := f.verifyGate, f.verifyEntered
		f.mu.Unlock()
		if gate != nil {
			if entered != nil {
				select {
				case entered <- struct{}{}:
				default:
				}
			}
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
		}
		ref := strings.TrimPrefix(r.URL.Path, "/transaction/verify/")
		f.mu.Lock()
		fail := f.failVerify
		tx, ok := f.transactions[ref]
		f.mu.Unlock()
		if fail {
			// Provider outage: transient 5xx, never a definitive answer.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": false, "message": "provider unavailable"})
			return
		}
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": false, "message": "not found"})
			return
		}
		write(w, tx)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakePaystack) failNextTransfer() {
	f.mu.Lock()
	f.failNext = true
	f.mu.Unlock()
}

// succeedThenDropNextTransfer makes the provider execute the next transfer
// successfully but drop the connection before responding.
func (f *fakePaystack) succeedThenDropNextTransfer() {
	f.mu.Lock()
	f.dropTransfer = true
	f.mu.Unlock()
}

// envelopeFailNextTransfer makes the next transfer initiation answer
// HTTP 200 with status:false and the given message (F3 regression: the
// outcome must be classified ambiguous at the provider layer, and the
// transfer must not be recorded as executed, so verification 404s).
func (f *fakePaystack) envelopeFailNextTransfer(message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.envelopeFailNext = true
	f.envelopeFailMsg = message
}

// setNextTransferStatus forces the next initiated transfer to report the
// given status (e.g. "reversed") (F3 regression).
func (f *fakePaystack) setNextTransferStatus(status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextStatusOverride = status
}

func (f *fakePaystack) failAllTransfers() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAlways = true
}

func (f *fakePaystack) dropNextVerifyN(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropVerifyTimes = n
}

// failVerifyTransactions toggles a transient collection-verification
// outage (reversal monitoring must skip without marking progress).
// gateVerifyTransactions blocks verification responses until the
// returned channel is closed; entered signals the first blocked call.
func (f *fakePaystack) gateVerifyTransactions() (release func(), entered <-chan struct{}) {
	gate := make(chan struct{})
	ent := make(chan struct{}, 1)
	f.mu.Lock()
	f.verifyGate = gate
	f.verifyEntered = ent
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		f.verifyGate = nil
		f.verifyEntered = nil
		f.mu.Unlock()
		close(gate)
	}, ent
}

func (f *fakePaystack) failVerifyTransactions(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failVerify = v
}

// dropNextVerify drops the next transfer verification connection.
func (f *fakePaystack) dropNextVerify() {
	f.mu.Lock()
	f.dropVerify = true
	f.mu.Unlock()
}

func (f *fakePaystack) transferCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.transferCalls
}

// addCollectionTransaction seeds a successful listed dedicated-account
// transfer into receiverAccount.
func (f *fakePaystack) addCollectionTransaction(reference, customerCode, receiverAccount string, amount int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.transactions[reference] = map[string]any{
		"id": 1, "reference": reference, "amount": amount, "status": "success", "currency": "NGN",
		"channel": "bank_transfer", "paid_at": time.Now().UTC().Format(time.RFC3339),
		"authorization": map[string]any{
			"channel": "dedicated_nuban", "card_type": "transfer",
			"receiver_bank_account_number": receiverAccount, "receiver_bank": "Test Bank",
		},
		"customer": map[string]any{"email": "customer@example.com", "customer_code": customerCode},
	}
}

// seedCollectionTransaction stores a verified dedicated-account transfer.
func (f *fakePaystack) seedCollectionTransaction(reference string, amount int64, receiverAccount string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.transactions[reference] = map[string]any{
		"id": 3, "reference": reference, "amount": amount, "status": "success", "currency": "NGN",
		"channel": "bank_transfer", "paid_at": time.Now().UTC().Format(time.RFC3339),
		"authorization": map[string]any{
			"channel": "dedicated_nuban", "card_type": "transfer",
			"receiver_bank_account_number": receiverAccount, "receiver_bank": "Test Bank",
		},
		"customer": map[string]any{"email": "customer@example.com", "customer_code": "CUS_test"},
	}
}

// addCardTransaction seeds a successful card payment belonging to the same
// customer: it must never be treated as a salary deposit.
func (f *fakePaystack) addCardTransaction(reference, customerCode string, amount int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.transactions[reference] = map[string]any{
		"id": 2, "reference": reference, "amount": amount, "status": "success", "currency": "NGN",
		"channel": "card", "paid_at": time.Now().UTC().Format(time.RFC3339),
		"authorization": map[string]any{"channel": "card", "card_type": "visa"},
		"customer":      map[string]any{"email": "customer@example.com", "customer_code": customerCode},
	}
}

func dropConnection(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		panic("test server does not support hijacking")
	}
	conn, _, err := hj.Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// fakeBytid emulates the documented Bytid API envelope and sandbox rules:
// id_number ending 00 -> not_found, 99 -> failed, 98 -> verified but face
// not_matched, anything else -> verified "ADAEZE TEST OKAFOR", dob 1990-01-15.
type fakeBytid struct {
	server   *httptest.Server
	mu       sync.Mutex
	sessions map[string]map[string]any
	byRef    map[string]map[string]any
	seq      int
	// omitRecord (audit toggle): verified responses carry NO data record
	// and NO field_matches (provider confirms existence only).
	omitRecord bool
}

func newFakeBytid(t *testing.T) *fakeBytid {
	t.Helper()
	f := &fakeBytid{sessions: map[string]map[string]any{}, byRef: map[string]map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/identity/", f.handleIdentity)
	mux.HandleFunc("/v1/liveness/sessions", func(w http.ResponseWriter, r *http.Request) {
		if !f.guard(w, r) {
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.seq++
		id := fmt.Sprintf("22222222-2222-4222-8222-%012d", f.seq)
		ref, _ := req["reference"].(string)
		sess := map[string]any{
			"id": id, "reference": ref, "environment": "test", "status": "pending",
			"live": false, "attempts": 0, "max_attempts": 3, "usable_for_face_match": false,
			"url": "https://verify.example/liveness/" + id, "amount_charged": 0,
			"expires_at": "2026-09-27T10:30:00.000Z", "created_at": "2026-09-27T10:00:00.000Z",
		}
		f.sessions[id] = sess
		f.mu.Unlock()
		writeBytid(w, http.StatusOK, sess)
	})
	mux.HandleFunc("/v1/liveness/sessions/", func(w http.ResponseWriter, r *http.Request) {
		if !f.guard(w, r) {
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/v1/liveness/sessions/")
		f.mu.Lock()
		defer f.mu.Unlock()
		var sess map[string]any
		if strings.HasSuffix(rest, "/simulate") {
			id := strings.TrimSuffix(rest, "/simulate")
			sess = f.sessions[id]
			if sess != nil {
				var req map[string]any
				_ = json.NewDecoder(r.Body).Decode(&req)
				outcome, _ := req["outcome"].(string)
				sess["status"] = outcome
				sess["live"] = outcome == "passed"
				sess["usable_for_face_match"] = outcome == "passed"
				sess["attempts"] = 1
			}
		} else {
			sess = f.sessions[rest]
		}
		if sess == nil {
			writeBytidError(w, http.StatusNotFound, "not_found", "Unknown liveness session.")
			return
		}
		writeBytid(w, http.StatusOK, sess)
	})
	mux.HandleFunc("/v1/verifications", func(w http.ResponseWriter, r *http.Request) {
		if !f.guard(w, r) {
			return
		}
		ref := r.URL.Query().Get("reference")
		f.mu.Lock()
		item, ok := f.byRef[ref]
		f.mu.Unlock()
		items := []any{}
		if ok {
			items = []any{item}
		}
		writeBytid(w, http.StatusOK, map[string]any{
			"items": items, "pagination": map[string]any{"page": 1, "per_page": 1, "total": len(items), "total_pages": 1},
		})
	})
	mux.HandleFunc("/v1/verifications/", func(w http.ResponseWriter, r *http.Request) {
		if !f.guard(w, r) {
			return
		}
		writeBytidError(w, http.StatusNotFound, "not_found", "Unknown verification id.")
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeBytid) guard(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") != "Bearer uvk_test_secret" {
		writeBytidError(w, http.StatusUnauthorized, "invalid_api_key", "Invalid API key.")
		return false
	}
	return true
}

func writeBytid(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": status < 400, "data": data, "request_id": "req_test"})
}

func writeBytidError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":    false,
		"error":      map[string]any{"code": code, "message": msg, "details": []string{"test"}},
		"request_id": "req_test",
	})
}

func (f *fakeBytid) setOmitRecord(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.omitRecord = v
}

func (f *fakeBytid) handleIdentity(w http.ResponseWriter, r *http.Request) {
	if !f.guard(w, r) {
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(raw, &req)
	idNumber, _ := req["id_number"].(string)
	first, _ := req["first_name"].(string)
	last, _ := req["last_name"].(string)
	dob, _ := req["dob"].(string)
	ref, _ := req["reference"].(string)

	facePath := strings.HasSuffix(r.URL.Path, "/face-match")
	livenessID, _ := req["liveness_session_id"].(string)
	liveness := "not_checked"
	if livenessID != "" {
		f.mu.Lock()
		sess := f.sessions[livenessID]
		f.mu.Unlock()
		if sess == nil || sess["status"] != "passed" {
			writeBytidError(w, 422, "liveness_not_usable", "Liveness session not usable.")
			return
		}
		liveness = "passed"
	}

	match := func(sent, want string) *bool {
		if sent == "" {
			return nil
		}
		b := strings.EqualFold(sent, want)
		return &b
	}
	suffix := ""
	if len(idNumber) >= 2 {
		suffix = idNumber[len(idNumber)-2:]
	}
	status := "verified"
	var rec any
	if suffix == "00" {
		status = "not_found"
	} else if suffix == "99" {
		status = "failed"
	} else {
		rec = map[string]any{
			"first_name": "ADAEZE", "middle_name": "TEST", "last_name": "OKAFOR",
			"full_name": "ADAEZE TEST OKAFOR", "date_of_birth": "15-Jan-1990",
			"gender": "Female", "phone_number": "08000000000",
		}
	}
	var face any
	if facePath {
		faceStatus := "matched"
		if suffix == "98" {
			faceStatus = "not_matched"
		}
		face = map[string]any{"status": faceStatus, "score": 92, "liveness": liveness}
	}
	f.mu.Lock()
	f.seq++
	vid := fmt.Sprintf("11111111-1111-4111-8111-%012d", f.seq)
	f.mu.Unlock()
	masked := idNumber
	if len(idNumber) == 11 {
		masked = idNumber[:3] + "*****" + idNumber[8:]
	}
	f.mu.Lock()
	omit := f.omitRecord
	f.mu.Unlock()
	fieldMatches := map[string]any{
		"first_name": match(first, "Adaeze"), "last_name": match(last, "Okafor"),
		"date_of_birth": match(dob, "1990-01-15"),
	}
	if omit {
		rec = nil
		fieldMatches = map[string]any{}
	}
	bytidResp := map[string]any{
		"id": vid, "reference": ref, "type": "bvn", "service": "bvn",
		"environment": "test", "status": status, "message": "ok",
		"id_number":     masked,
		"field_matches": fieldMatches,
		"face_match":    face, "duplicate_check": nil, "aml_screening": nil,
		"data": rec, "amount_charged": 0, "currency": "NGN",
		"created_at": "2026-09-27T10:00:00.000Z",
	}
	f.mu.Lock()
	f.byRef[ref] = bytidResp
	f.mu.Unlock()
	writeBytid(w, http.StatusOK, bytidResp)
}
