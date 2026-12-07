package paystack

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payment/gateway/gatewaytest"
)

// newContractAdapter serves the Paystack endpoints the contract exercises.
func newContractAdapter(t *testing.T) *Adapter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/bank":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":[{"name":"Test Bank","code":"058","slug":"test-bank","country":"Nigeria"}]}`))
		case r.URL.Path == "/bank/resolve":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":{"account_number":"0123456789","account_name":"JOHN DOE"}}`))
		case r.URL.Path == "/transferrecipient":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":{"recipient_code":"RCP_1","name":"John","type":"nuban"}}`))
		case r.URL.Path == "/transfer":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":{"transfer_code":"TRF_1","reference":"contract-ref","status":"success","amount":12345,"reason":"test"}}`))
		case r.URL.Path == "/transfer/verify/contract-ref":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":{"transfer_code":"TRF_1","reference":"contract-ref","status":"success","amount":12345}}`))
		case r.URL.Path == "/transaction":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":[{"id":1,"reference":"dep-1","amount":500,"status":"success","currency":"NGN","paid_at":"2026-09-27T10:00:02.000Z","authorization":{"channel":"dedicated_nuban","receiver_bank_account_number":"0000000001"},"customer":{"email":"a@example.com","customer_code":"CUS_1"}}]}`))
		case r.URL.Path == "/transaction/verify/dep-1":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":{"id":1,"reference":"dep-1","amount":500,"status":"success","currency":"NGN","authorization":{"channel":"dedicated_nuban","receiver_bank_account_number":"0000000001"},"customer":{"email":"a@example.com","customer_code":"CUS_1"}}}`))
		case r.URL.Path == "/customer/CUS_1":
			_, _ = w.Write([]byte(`{"status":true,"message":"ok","data":{"customer_code":"CUS_1","dedicated_account":{"account_number":"0000000001","account_name":"PAYSPLIT/A","active":true,"bank":{"name":"Test Bank","slug":"test-bank"}}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return NewAdapter(NewClient(srv.URL, "sk_test", srv.Client()))
}

// The Paystack adapter satisfies the same provider contract as any gateway.
func TestPaystackAdapterContract(t *testing.T) {
	gatewaytest.Contract(t, newContractAdapter(t), gatewaytest.WithWebhookHeaders(func(body []byte) http.Header {
		h := http.Header{}
		h.Set("X-Paystack-Signature", SignWebhook(body, "sk_test"))
		return h
	}))
}

// Provider errors are classified consistently from Paystack responses.
func TestPaystackErrorClassification(t *testing.T) {
	cases := []struct {
		status int
		kind   gateway.ErrorKind
	}{
		{http.StatusUnauthorized, gateway.ErrAuthentication},
		{http.StatusUnprocessableEntity, gateway.ErrInvalidRequest},
		{http.StatusTooManyRequests, gateway.ErrRateLimited},
		{http.StatusInternalServerError, gateway.ErrAmbiguous},
		{http.StatusServiceUnavailable, gateway.ErrUnavailable},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(`{"status":false,"message":"provider says no"}`))
		}))
		a := NewAdapter(NewClient(srv.URL, "sk_test", srv.Client()))
		_, err := a.VerifyTransfer(context.Background(), "ref")
		var pe *gateway.ProviderError
		if !errors.As(err, &pe) || pe.Kind != c.kind {
			t.Fatalf("status %d: got %v want kind %s", c.status, err, c.kind)
		}
		srv.Close()
	}
}

// F3 regression: HTTP 200 with status:false on a financial write is NOT an
// authoritative rejection — it must classify ambiguous regardless of the
// free-text message.
func TestPaystackEnvelopeFailure200IsAmbiguous(t *testing.T) {
	for _, msg := range []string{"Transaction currently being processed", "ZQX unexpected frobnicate"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":false,"message":"` + msg + `"}`))
		}))
		a := NewAdapter(NewClient(srv.URL, "sk_test", srv.Client()))
		_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{RecipientCode: "RCP", AmountKobo: 100, Reference: "r1"})
		var pe *gateway.ProviderError
		if !errors.As(err, &pe) || pe.Kind != gateway.ErrAmbiguous || !pe.Ambiguous() {
			t.Fatalf("msg %q: got %v, want ErrAmbiguous", msg, err)
		}
		srv.Close()
	}
}

// A transport failure is ambiguous, never a confirmed failure.
func TestPaystackTransportErrorIsAmbiguous(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close() // force a connection failure
	a := NewAdapter(NewClient(url, "sk_test", http.DefaultClient))
	_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{RecipientCode: "RCP", AmountKobo: 1, Reference: "r"})
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || !pe.Ambiguous() {
		t.Fatalf("got %v, want ambiguous provider error", err)
	}
}

// A disabled integration is reported as unavailable, not as a payment failure.
func TestPaystackDisabledIsUnavailable(t *testing.T) {
	a := NewAdapter(NewClient("http://localhost", "", nil))
	_, err := a.InitiateTransfer(context.Background(), gateway.TransferRequest{})
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || pe.Kind != gateway.ErrUnavailable {
		t.Fatalf("got %v", err)
	}
}
