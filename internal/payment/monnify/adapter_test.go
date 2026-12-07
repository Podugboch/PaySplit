package monnify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// mockMonnify emulates the documented Monnify endpoints used by the adapter.
type mockMonnify struct {
	mu              sync.Mutex
	server          *httptest.Server
	loginCalls      int
	transferCalls   int
	transferBody    map[string]any
	transferDrop    bool
	status          string
	tokenFail       bool
	envelopeFail    bool
	envelopeCode    string
	envelopeMessage string
}

func newMockMonnify(t *testing.T) *mockMonnify {
	m := &mockMonnify{status: "SUCCESS"}
	mux := http.NewServeMux()
	writeEnv := func(w http.ResponseWriter, body any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"requestSuccessful": true, "responseMessage": "ok",
			"responseCode": "0", "responseBody": body})
	}
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.loginCalls++
		fail := m.tokenFail
		m.mu.Unlock()
		if r.Header.Get("Authorization") == "" || !strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if fail {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"requestSuccessful":false,"responseMessage":"bad credentials"}`))
			return
		}
		writeEnv(w, map[string]any{"accessToken": "mock-token", "expiresIn": 3600})
	})
	mux.HandleFunc("/api/v2/disbursements/account/validate", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("accountNumber") == "" || r.URL.Query().Get("bankCode") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeEnv(w, map[string]any{"accountNumber": r.URL.Query().Get("accountNumber"),
			"accountName": "JANE DOE", "bankCode": r.URL.Query().Get("bankCode")})
	})
	mux.HandleFunc("/api/v2/bank-transfer/reserved-accounts", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["bvn"] == nil && body["nin"] == nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"requestSuccessful": false,
				"responseMessage": "BVN or NIN is required.", "responseCode": "99"})
			return
		}
		// Real sandbox shape (verified): issued accounts nest under accounts[].
		writeEnv(w, map[string]any{"accountReference": body["accountReference"],
			"accountName": "PAYSPLIT/JANE", "currencyCode": "NGN", "status": "ACTIVE", "customerEmail": body["customerEmail"],
			"accounts": []map[string]any{{"accountName": "PAYSPLIT/JANE", "accountNumber": "5555555555",
				"bankName": "Moniepoint MFB", "bankCode": "50515"}}})
	})
	mux.HandleFunc("/api/v2/bank-transfer/reserved-accounts/", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, map[string]any{"accountReference": strings.TrimPrefix(r.URL.Path, "/api/v2/bank-transfer/reserved-accounts/"),
			"accountNumber": "5555555555", "status": "ACTIVE"})
	})
	mux.HandleFunc("/api/v2/disbursements/single/summary", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, map[string]any{"reference": r.URL.Query().Get("reference"), "amount": 100,
			"status": m.status, "transactionReference": "MNFY-1"})
	})
	mux.HandleFunc("/api/v2/disbursements/single/transactions", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, map[string]any{"content": []map[string]any{{"reference": "t1", "amount": 100, "status": "SUCCESS"}}})
	})
	mux.HandleFunc("/api/v2/disbursements/single", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		m.transferCalls++
		m.transferBody = body
		drop := m.transferDrop
		envFail, envCode, envMsg := m.envelopeFail, m.envelopeCode, m.envelopeMessage
		m.mu.Unlock()
		if envFail {
			// HTTP 200 envelope failure (requestSuccessful=false).
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"requestSuccessful": false,
				"responseMessage": envMsg, "responseCode": envCode})
			return
		}
		if drop {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		writeEnv(w, map[string]any{"reference": body["reference"], "amount": body["amount"],
			"status": "SUCCESS", "transactionReference": "MNFY-1"})
	})
	mux.HandleFunc("/api/v1/banks", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, []map[string]any{
			{"name": "Test Bank", "code": "058", "ussdTemplate": nil, "baseUssdCode": "*737#", "transferUssdTemplate": nil},
			{"name": "Access bank", "code": "044", "ussdTemplate": "*901*Amount*AccountNumber#", "baseUssdCode": "*901#", "transferUssdTemplate": "*901*AccountNumber#"},
		})
	})
	mux.HandleFunc("/api/v2/disbursements/wallet-balance", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("accountNumber") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeEnv(w, map[string]any{"availableBalance": 1234.56, "ledgerBalance": 1300.00,
			"accountNumber": r.URL.Query().Get("accountNumber"), "currency": "NGN"})
	})
	mux.HandleFunc("/api/v2/merchant/transactions/query", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, map[string]any{"paymentReference": r.URL.Query().Get("paymentReference"),
			"transactionReference": "MNFY-TX-1", "amountPaid": "150.00", "paymentStatus": "PAID",
			"currency": "NGN", "paymentMethod": "ACCOUNT_TRANSFER",
			"product":  map[string]any{"type": "RESERVED_ACCOUNT", "reference": "paysplit-ref"},
			"customer": map[string]any{"email": "a@example.com"}})
	})
	mux.HandleFunc("/api/v1/bank-transfer/reserved-accounts/transactions", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, map[string]any{"content": []map[string]any{{
			"transactionReference": "MNFY-TX-1", "paymentReference": "pay-ref-1", "amountPaid": "150.00",
			"paymentStatus": "PAID", "paymentMethod": "ACCOUNT_TRANSFER", "currency": "NGN",
			"customer": map[string]any{"email": "a@example.com"},
		}}})
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func newTestAdapter(t *testing.T, m *mockMonnify) *Adapter {
	t.Helper()
	return NewAdapter(NewClient(Config{
		BaseURL: m.server.URL, APIKey: "api-key", SecretKey: "secret-key",
		ContractCode: "contract", SourceAccountNumber: "0099887766", HTTPClient: m.server.Client(),
	}))
}

func TestAuthenticationTokenIsCached(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	for i := 0; i < 3; i++ {
		if _, err := a.ResolveAccount(context.Background(), "0123456789", "058"); err != nil {
			t.Fatal(err)
		}
	}
	if m.loginCalls != 1 {
		t.Fatalf("login calls = %d, want 1 (cached)", m.loginCalls)
	}
}

func TestMissingCredentialsAreUnavailable(t *testing.T) {
	a := NewAdapter(NewClient(Config{}))
	caps := a.Capabilities()
	if !caps.Has(gateway.CapTransferInitiation) {
		t.Fatal("capability should be declared; the error is returned at call time")
	}
	_, err := a.VerifyTransfer(context.Background(), "ref")
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || pe.Kind != gateway.ErrUnavailable {
		t.Fatalf("err = %v, want unavailable", err)
	}
}

func TestInvalidCredentialsAreAuthenticationErrors(t *testing.T) {
	m := newMockMonnify(t)
	m.tokenFail = true
	a := newTestAdapter(t, m)
	_, err := a.ResolveAccount(context.Background(), "0123456789", "058")
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || pe.Kind != gateway.ErrAuthentication {
		t.Fatalf("err = %v, want authentication", err)
	}
}

func TestAccountResolution(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	r, err := a.ResolveAccount(context.Background(), "0123456789", "058")
	if err != nil || r.AccountName != "JANE DOE" {
		t.Fatalf("resolve = %+v %v", r, err)
	}
}

func TestBankListingUsesDocumentedEndpoint(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	if !a.Capabilities().Has(gateway.CapBankListing) {
		t.Fatal("bank listing capability should be declared (documented GET /api/v1/banks)")
	}
	banks, err := a.ListBanks(context.Background())
	if err != nil || len(banks) != 2 || banks[0].Code != "058" || banks[0].Name != "Test Bank" {
		t.Fatalf("banks = %+v err=%v", banks, err)
	}
}

func TestWalletBalanceParsesExactKobo(t *testing.T) {
	m := newMockMonnify(t)
	c := NewClient(Config{BaseURL: m.server.URL, APIKey: "api-key", SecretKey: "secret-key",
		ContractCode: "contract", SourceAccountNumber: "0099887766", HTTPClient: m.server.Client()})
	wb, err := c.GetWalletBalance(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if wb.AvailableKobo != 123456 || wb.LedgerKobo != 130000 || wb.Currency != "NGN" {
		t.Fatalf("wallet balance = %+v, want 123456/130000 NGN kobo", wb)
	}
}

func TestReservedAccountRequiresIdentity(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	_, err := a.ProvisionVirtualAccount(context.Background(), gateway.VirtualAccountRequest{Email: "a@example.com"})
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || pe.Kind != gateway.ErrInvalidRequest {
		t.Fatalf("err = %v, want invalid request", err)
	}
	acct, err := a.ProvisionVirtualAccount(context.Background(), gateway.VirtualAccountRequest{
		Email: "a@example.com", FirstName: "Jane", LastName: "Doe", IdentityType: "bvn", IdentityNumber: "12345678901"})
	if err != nil || acct.AccountNumber != "5555555555" || acct.Provider != ProviderName {
		t.Fatalf("provision = %+v %v", acct, err)
	}
}

func TestTransferAmountIsExactKoboToNaira(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{
		AmountKobo: 12345, Reference: "payout-ref", Reason: "salary",
		Destination: &gateway.TransferDestination{AccountNumber: "0123456789", BankCode: "058", AccountName: "JANE DOE"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.transferBody["amount"]; got != float64(123.45) {
		t.Fatalf("amount sent = %v, want 123.45 naira", got)
	}
}

func TestTransferRequiresDestination(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{AmountKobo: 100, Reference: "r"})
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || pe.Kind != gateway.ErrInvalidRequest {
		t.Fatalf("err = %v", err)
	}
	if m.transferCalls != 0 {
		t.Fatal("provider was called without destination")
	}
}

func TestTransferStatusNormalization(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	cases := map[string]gateway.TransferStatus{
		"SUCCESS": gateway.TransferSuccess, "COMPLETED": gateway.TransferSuccess,
		"FAILED": gateway.TransferFailed, "EXPIRED": gateway.TransferFailed,
		"REVERSED":              gateway.TransferReversed,
		"PENDING_AUTHORIZATION": gateway.TransferProcessing, "IN_PROGRESS": gateway.TransferProcessing,
		"PENDING": gateway.TransferProcessing, "SOMETHING_NEW": gateway.TransferUnknown,
	}
	for raw, want := range cases {
		m.status = raw
		r, err := a.VerifyTransfer(context.Background(), "ref")
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if r.Status != want || r.RawStatus != raw {
			t.Fatalf("%s: got %s (%s), want %s", raw, r.Status, r.RawStatus, want)
		}
	}
}

// F3 regression: an HTTP-200 envelope failure with an unrecognized
// responseCode/message must classify AMBIGUOUS (never terminal), even when
// the message text says the transaction is being processed. Classification
// must come from documented codes, not message substrings.
func TestUnrecognizedEnvelopeFailureIsAmbiguous(t *testing.T) {
	cases := []struct{ name, code, msg string }{
		{"currently_being_processed", "W99", "Transaction currently being processed, please re-query the transaction status"},
		{"unknown_code_unknown_message", "ZZ7", "ZQX unexpected frobnicate"},
		{"empty_code", "", "something happened"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockMonnify(t)
			m.envelopeFail = true
			m.envelopeCode = tc.code
			m.envelopeMessage = tc.msg
			a := newTestAdapter(t, m)
			_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{
				AmountKobo: 1000, Reference: "ref-ambig",
				Destination: &gateway.TransferDestination{AccountNumber: "0123456789", BankCode: "058", AccountName: "JANE DOE"},
			})
			if err == nil {
				t.Fatal("expected error")
			}
			pe, ok := gateway.AsProviderError(err)
			if !ok {
				t.Fatalf("error is not a ProviderError: %T %v", err, err)
			}
			if pe.Kind != gateway.ErrAmbiguous || !pe.Ambiguous() {
				t.Fatalf("kind=%s ambiguous=%v, want ErrAmbiguous", pe.Kind, pe.Ambiguous())
			}
			if pe.RawStatus != tc.code {
				t.Fatalf("raw status = %q, want responseCode %q preserved", pe.RawStatus, tc.code)
			}
			if m.transferCalls != 1 {
				t.Fatalf("transfer calls = %d, want 1", m.transferCalls)
			}
		})
	}
}

// F3 regression: only documented authoritative-rejection codes classify as
// terminal-class; D05 (reference already used) stays ambiguous because a
// prior submission may exist.
func TestDocumentedEnvelopeCodesClassifyDeterministically(t *testing.T) {
	cases := []struct {
		code string
		want gateway.ErrorKind
	}{
		{"D04", gateway.ErrInsufficientFunding},
		{"D06", gateway.ErrInvalidRequest},
		{"D05", gateway.ErrAmbiguous},
		{"D07", gateway.ErrAmbiguous},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			m := newMockMonnify(t)
			m.envelopeFail = true
			m.envelopeCode = tc.code
			m.envelopeMessage = "documented failure"
			a := newTestAdapter(t, m)
			_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{
				AmountKobo: 1000, Reference: "ref-" + tc.code,
				Destination: &gateway.TransferDestination{AccountNumber: "0123456789", BankCode: "058", AccountName: "JANE DOE"},
			})
			pe, ok := gateway.AsProviderError(err)
			if !ok {
				t.Fatalf("error is not a ProviderError: %T %v", err, err)
			}
			if pe.Kind != tc.want {
				t.Fatalf("code %s kind=%s, want %s", tc.code, pe.Kind, tc.want)
			}
		})
	}
}

func TestDroppedTransferResponseIsAmbiguous(t *testing.T) {
	m := newMockMonnify(t)
	m.transferDrop = true
	a := newTestAdapter(t, m)
	_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{
		AmountKobo: 100, Reference: "r",
		Destination: &gateway.TransferDestination{AccountNumber: "0123456789", BankCode: "058", AccountName: "X"},
	})
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || !pe.Ambiguous() {
		t.Fatalf("err = %v, want ambiguous", err)
	}
}

func TestRateLimitClassification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "auth") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"requestSuccessful":true,"responseBody":{"accessToken":"t","expiresIn":3600}}`))
			return
		}
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	a := NewAdapter(NewClient(Config{BaseURL: srv.URL, APIKey: "k", SecretKey: "s", HTTPClient: srv.Client()}))
	_, err := a.ResolveAccount(context.Background(), "0123456789", "058")
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || pe.Kind != gateway.ErrRateLimited || pe.RetryAfter == 0 {
		t.Fatalf("err = %v, want rate limited with Retry-After", err)
	}
}

func TestWebhookSignature(t *testing.T) {
	body := []byte(`{"eventType":"SUCCESSFUL_TRANSACTION","eventData":{"paymentReference":"p1"}}`)
	sig := SignWebhook(body, "secret")
	if !VerifySignature(body, sig, "secret") {
		t.Fatal("valid signature rejected")
	}
	if VerifySignature(append(body, ' '), sig, "secret") {
		t.Fatal("tampered body accepted")
	}
	if VerifySignature(body, sig, "wrong") {
		t.Fatal("wrong secret accepted")
	}
	if VerifySignature(body, "", "secret") {
		t.Fatal("empty signature accepted")
	}
}

func TestUnsignedWebhookPolicy(t *testing.T) {
	m := newMockMonnify(t)
	body := []byte(`{"eventType":"SUCCESSFUL_TRANSACTION","eventData":{"paymentReference":"p1"}}`)
	stricta := newTestAdapter(t, m)
	if stricta.VerifyWebhook(body, http.Header{}) {
		t.Fatal("unsigned webhook accepted by default")
	}
	permissive := NewAdapter(NewClient(Config{BaseURL: m.server.URL, APIKey: "k", SecretKey: "s",
		AllowUnsignedSandboxWebhooks: true}))
	if !permissive.VerifyWebhook(body, http.Header{}) {
		t.Fatal("unsigned sandbox webhook rejected when explicitly allowed")
	}
	prod := NewAdapter(NewClient(Config{BaseURL: m.server.URL, APIKey: "k", SecretKey: "s",
		AllowUnsignedSandboxWebhooks: true, Production: true}))
	if prod.VerifyWebhook(body, http.Header{}) {
		t.Fatal("unsigned webhook accepted in production")
	}
}

func TestWebhookNormalization(t *testing.T) {
	m := newMockMonnify(t)
	a := newTestAdapter(t, m)
	body := []byte(`{"eventType":"SUCCESSFUL_TRANSACTION","eventData":{"transactionReference":"MNFY-TX-1","paymentReference":"pay-ref-1","amountPaid":"150.00","paymentStatus":"PAID","product":{"reference":"paysplit-ref"}}}`)
	ev, err := a.NormalizeWebhook(body)
	if err != nil {
		t.Fatal(err)
	}
	if ev.EventType != "deposit.success" || ev.Reference != "pay-ref-1" || ev.AmountKobo != 15000 || ev.AccountReference != "paysplit-ref" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.RawType != "SUCCESSFUL_TRANSACTION" {
		t.Fatalf("raw type lost: %q", ev.RawType)
	}
	if _, err := a.NormalizeWebhook([]byte(`{}`)); err == nil {
		t.Fatal("invalid payload accepted")
	}
}

func TestKoboNairaRoundTrip(t *testing.T) {
	cases := []int64{0, 1, 99, 100, 12345, 1_000_000_00}
	for _, k := range cases {
		got, err := NairaToKobo(KoboToNaira(k))
		if err != nil || got != k {
			t.Fatalf("%d -> %s -> %d (%v)", k, KoboToNaira(k), got, err)
		}
	}
	if _, err := NairaToKobo("abc"); err == nil {
		t.Fatal("invalid amount accepted")
	}
}
