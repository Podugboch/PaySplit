package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/internal/worker"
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
	bytid    *fakeBytid
	ctx      context.Context
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	testsupport.ResetDB(t, sharedDB)
	ps := newFakePaystack(t)
	bt := newFakeBytid(t)
	cfg := testConfig(sharedDSN, ps.server.URL, bt.server.URL)
	ctx, cancel := context.WithCancel(context.Background())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		cancel()
		t.Fatalf("build app: %v", err)
	}
	srv := httptest.NewServer(a.Router)
	h := &harness{t: t, app: a, server: srv, db: sharedDB, cfg: cfg, runner: a.NewRunner(), paystack: ps, bytid: bt, ctx: ctx}
	t.Cleanup(func() {
		srv.Close()
		cancel()
		a.Close()
	})
	return h
}

func testConfig(dsn, paystackURL, bytidURL string) *config.Config {
	return &config.Config{
		Env: "test", AppName: "PaySplit Test", BaseURL: "http://localhost",
		HTTPAddr: ":0", ShutdownTimeout: time.Second,
		DatabaseURL: dsn, DBMaxConns: 10, DBMinConns: 1, AutoMigrate: false,
		RequestTimeout: 10 * time.Second,
		JWTSecret:      strings.Repeat("j", 48), JWTIssuer: "paysplit", JWTAudience: "paysplit-api",
		AccessTTL: 15 * time.Minute, RefreshTTL: time.Hour, RefreshPepper: "test-refresh-pepper",
		PasswordMinLength: 10, EmailVerificationRequired: false,
		PaystackEnabled: true, PaystackSecretKey: "sk_test_secret", PaystackBaseURL: paystackURL,
		PaystackWebhookSecret: "sk_test_secret", PaystackPreferredBank: "test-bank",
		KYCProvider: "bytid", BytidEnabled: true, BytidAPIKey: "uvk_test_secret", BytidBaseURL: bytidURL + "/v1",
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

// sendDeposit sends a signed Paystack charge.success webhook.
func (h *harness) sendDeposit(reference string, amountKobo int64, email string) {
	h.t.Helper()
	payload := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": time.Now().UnixNano(), "reference": reference, "amount": amountKobo,
			"status": "success", "paid_at": time.Now().UTC().Format(time.RFC3339),
			"customer": map[string]any{"email": email},
		},
	}
	h.sendWebhook(payload)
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

// fakePaystack emulates the Paystack endpoints PaySplit uses.
type fakePaystack struct {
	server   *httptest.Server
	mu       sync.Mutex
	statuses map[string]string
	failNext bool
}

func newFakePaystack(t *testing.T) *fakePaystack {
	f := &fakePaystack{statuses: map[string]string{}}
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok", "data": data})
	}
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
		status := "success"
		if f.failNext {
			status = "failed"
			f.failNext = false
		}
		f.statuses[req.Reference] = status
		f.mu.Unlock()
		amount, _ := strconv.ParseInt(req.Amount, 10, 64)
		write(w, map[string]any{
			"id": 1, "transfer_code": "TRF_test_1", "reference": req.Reference,
			"amount": amount, "status": status, "reason": "test payout",
		})
	})
	mux.HandleFunc("/transfer/verify/", func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimPrefix(r.URL.Path, "/transfer/verify/")
		f.mu.Lock()
		status, ok := f.statuses[ref]
		f.mu.Unlock()
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": false, "message": "not found"})
			return
		}
		write(w, map[string]any{"id": 1, "transfer_code": "TRF_test_1", "reference": ref, "status": status})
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

// fakeBytid emulates the documented Bytid API envelope and sandbox rules:
// id_number ending 00 -> not_found, 99 -> failed, 98 -> verified but face
// not_matched, anything else -> verified "ADAEZE TEST OKAFOR", dob 1990-01-15.
type fakeBytid struct {
	server   *httptest.Server
	mu       sync.Mutex
	sessions map[string]map[string]any
	seq      int
}

func newFakeBytid(t *testing.T) *fakeBytid {
	t.Helper()
	f := &fakeBytid{sessions: map[string]map[string]any{}}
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
		writeBytid(w, http.StatusOK, map[string]any{
			"items": []any{}, "pagination": map[string]any{"page": 1, "per_page": 1, "total": 0, "total_pages": 1},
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
	writeBytid(w, http.StatusOK, map[string]any{
		"id": vid, "reference": ref, "type": "bvn", "service": "bvn",
		"environment": "test", "status": status, "message": "ok",
		"id_number": masked,
		"field_matches": map[string]any{
			"first_name": match(first, "Adaeze"), "last_name": match(last, "Okafor"),
			"date_of_birth": match(dob, "1990-01-15"),
		},
		"face_match": face, "duplicate_check": nil, "aml_screening": nil,
		"data": rec, "amount_charged": 0, "currency": "NGN",
		"created_at": "2026-09-27T10:00:00.000Z",
	})
}
