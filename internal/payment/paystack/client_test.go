package paystack

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientRequestsAndResponses(t *testing.T) {
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/bank":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok",
				"data": []map[string]any{{"name": "Test Bank", "code": "058"}}})
		case r.URL.Path == "/bank/resolve":
			if r.URL.Query().Get("account_number") != "0123456789" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": false, "message": "invalid account"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok",
				"data": map[string]any{"account_number": "0123456789", "account_name": "JOHN DOE"}})
		case r.URL.Path == "/transferrecipient":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["type"] != "nuban" {
				t.Errorf("unexpected recipient body: %v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok",
				"data": map[string]any{"recipient_code": "RCP_1"}})
		case r.URL.Path == "/transfer":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok",
				"data": map[string]any{"transfer_code": "TRF_1", "reference": "ref-1", "status": "success", "amount": 1000}})
		case strings.HasPrefix(r.URL.Path, "/transfer/verify/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok",
				"data": map[string]any{"reference": "ref-1", "status": "success"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "sk_test", srv.Client())
	ctx := context.Background()
	banks, err := c.ListBanks(ctx)
	if err != nil || len(banks) != 1 || banks[0].Code != "058" {
		t.Fatalf("banks: %v %v", banks, err)
	}
	resolved, err := c.ResolveAccount(ctx, "0123456789", "058")
	if err != nil || resolved.AccountName != "JOHN DOE" {
		t.Fatalf("resolve: %v %v", resolved, err)
	}
	recipient, err := c.CreateTransferRecipient(ctx, "John", "0123456789", "058")
	if err != nil || recipient.RecipientCode != "RCP_1" {
		t.Fatalf("recipient: %v %v", recipient, err)
	}
	transfer, err := c.InitiateTransfer(ctx, "RCP_1", 1000, "salary", "ref-1")
	if err != nil || transfer.Status != "success" {
		t.Fatalf("transfer: %v %v", transfer, err)
	}
	verified, err := c.VerifyTransfer(ctx, "ref-1")
	if err != nil || verified.Reference != "ref-1" {
		t.Fatalf("verify: %v %v", verified, err)
	}
	if sawAuth != "Bearer sk_test" {
		t.Fatalf("missing bearer auth: %q", sawAuth)
	}
}

func TestClientAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": false, "message": "invalid account"})
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "sk_test", srv.Client())
	_, err := c.ResolveAccount(context.Background(), "0000000000", "058")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Message != "invalid account" {
		t.Fatalf("expected APIError, got %v", err)
	}
}

func TestDisabledClientNeverFabricates(t *testing.T) {
	c := NewClient("http://localhost", "", nil)
	if c.Enabled() {
		t.Fatal("client should be disabled")
	}
	if _, err := c.ListBanks(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
}

func TestCreateDedicatedAccountOmitsEmptyPreferredBank(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": true, "message": "ok",
			"data": map[string]any{"account_number": "9999999999", "account_name": "PAYSPLIT", "bank_name": "Provider Bank"}})
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "sk_test", srv.Client())
	ctx := context.Background()

	if _, err := c.CreateDedicatedAccount(ctx, "CUS_1", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateDedicatedAccount(ctx, "CUS_1", "  "); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateDedicatedAccount(ctx, "CUS_1", "example-bank"); err != nil {
		t.Fatal(err)
	}
	if _, ok := bodies[0]["preferred_bank"]; ok {
		t.Fatalf("preferred_bank must be omitted when empty: %v", bodies[0])
	}
	if _, ok := bodies[1]["preferred_bank"]; ok {
		t.Fatalf("whitespace preferred_bank must be omitted: %v", bodies[1])
	}
	if bodies[2]["preferred_bank"] != "example-bank" {
		t.Fatalf("preferred_bank not forwarded: %v", bodies[2])
	}
}

func TestWebhookSignature(t *testing.T) {
	body := []byte(`{"event":"charge.success","data":{"reference":"abc"}}`)
	sig := SignWebhook(body, "sk_secret")
	if !VerifyWebhookSignature(body, sig, "sk_secret") {
		t.Fatal("valid signature rejected")
	}
	if VerifyWebhookSignature(body, sig, "wrong") {
		t.Fatal("wrong secret accepted")
	}
	if VerifyWebhookSignature([]byte("tampered"), sig, "sk_secret") {
		t.Fatal("tampered body accepted")
	}
	if VerifyWebhookSignature(body, "", "sk_secret") {
		t.Fatal("empty signature accepted")
	}
}
