package gateway_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payment/gateway/gatewaytest"
	"github.com/Podugboch/PaySplit/internal/resilience"
)

func newResilient(t *testing.T, f *gatewaytest.FakeProvider, threshold int) (*gateway.ResilientProvider, *resilience.Metrics) {
	t.Helper()
	metrics := resilience.NewMetrics()
	r := gateway.NewResilientProvider(f, gateway.ResilientConfig{
		BreakerFailureThreshold: threshold,
		BreakerSuccessThreshold: 1,
		BreakerRecoveryPeriod:   20 * time.Millisecond,
		BreakerHalfOpenMax:      1,
		RetryMaxAttempts:        2,
		RetryInitialDelay:       time.Millisecond,
		RetryMaxDelay:           5 * time.Millisecond,
		RetryMaxTotal:           time.Second,
		RetryBudget:             50,
		JitterFraction:          0,
	}, metrics, nil)
	return r, metrics
}

func unavailableErr() error {
	return &gateway.ProviderError{Provider: "fake", Operation: "initiate_transfer", Kind: gateway.ErrUnavailable}
}

func TestCircuitOpensBlocksAndRecovers(t *testing.T) {
	f := gatewaytest.NewFakeProvider()
	r, _ := newResilient(t, f, 2)
	ctx := context.Background()
	req := gateway.TransferRequest{RecipientCode: "R", AmountKobo: 1, Reference: "ref"}

	f.InitiateErr = unavailableErr()
	for i := 0; i < 2; i++ {
		if _, err := r.InitiateTransfer(ctx, req); err == nil {
			t.Fatal("expected provider error")
		}
	}
	// The circuit is now open: the call is blocked without reaching the provider.
	f.InitiateErr = nil
	f.InitiateCalls = 0
	_, err := r.InitiateTransfer(ctx, req)
	var pe *gateway.ProviderError
	if !errors.As(err, &pe) || pe.Kind != gateway.ErrUnavailable {
		t.Fatalf("err = %v, want circuit open", err)
	}
	if f.InitiateCalls != 0 {
		t.Fatalf("open circuit still called provider %d times", f.InitiateCalls)
	}
	// After the recovery period, a successful probe closes the circuit.
	time.Sleep(25 * time.Millisecond)
	if _, err := r.InitiateTransfer(ctx, req); err != nil {
		t.Fatalf("half-open probe failed: %v", err)
	}
	if _, err := r.InitiateTransfer(ctx, req); err != nil {
		t.Fatalf("closed circuit failed: %v", err)
	}
}

func TestBusinessRejectionsDoNotOpenCircuit(t *testing.T) {
	f := gatewaytest.NewFakeProvider()
	r, _ := newResilient(t, f, 1)
	ctx := context.Background()
	f.InitiateErr = &gateway.ProviderError{Provider: "fake", Operation: "initiate_transfer", Kind: gateway.ErrInvalidRequest}
	for i := 0; i < 5; i++ {
		_, _ = r.InitiateTransfer(ctx, gateway.TransferRequest{RecipientCode: "R", AmountKobo: 1, Reference: "ref"})
	}
	f.InitiateErr = nil
	if _, err := r.InitiateTransfer(ctx, gateway.TransferRequest{RecipientCode: "R", AmountKobo: 1, Reference: "ref2"}); err != nil {
		t.Fatalf("circuit opened by business rejection: %v", err)
	}
}

func TestTransferWritesAreNotRetried(t *testing.T) {
	f := gatewaytest.NewFakeProvider()
	r, _ := newResilient(t, f, 100)
	f.InitiateErr = &gateway.ProviderError{Provider: "fake", Operation: "initiate_transfer",
		Kind: gateway.ErrUnavailable, RetryAfter: time.Millisecond}
	_, _ = r.InitiateTransfer(context.Background(), gateway.TransferRequest{RecipientCode: "R", AmountKobo: 1, Reference: "ref"})
	if f.InitiateCalls != 1 {
		t.Fatalf("transfer initiation attempted %d times, want 1", f.InitiateCalls)
	}
}

func TestReadOnlyCallsAreRetried(t *testing.T) {
	f := gatewaytest.NewFakeProvider()
	r, _ := newResilient(t, f, 100)
	ctx := context.Background()
	if _, err := r.InitiateTransfer(ctx, gateway.TransferRequest{RecipientCode: "R", AmountKobo: 1, Reference: "retry-ref"}); err != nil {
		t.Fatal(err)
	}
	f.VerifyCalls, f.VerifyFailures = 0, 1
	if _, err := r.VerifyTransfer(ctx, "retry-ref"); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if f.VerifyCalls != 2 {
		t.Fatalf("verify calls = %d, want 2 (one failure + one retry)", f.VerifyCalls)
	}
}

func TestWebhookIngestionSurvivesOpenTransferCircuit(t *testing.T) {
	f := gatewaytest.NewFakeProvider()
	r, _ := newResilient(t, f, 1)
	ctx := context.Background()
	f.InitiateErr = unavailableErr()
	_, _ = r.InitiateTransfer(ctx, gateway.TransferRequest{RecipientCode: "R", AmountKobo: 1, Reference: "ref"})
	if _, err := r.InitiateTransfer(ctx, gateway.TransferRequest{RecipientCode: "R", AmountKobo: 1, Reference: "ref2"}); err == nil {
		t.Fatal("circuit should be open")
	}
	// Webhook verification and normalization are not gated by the breaker.
	h := http.Header{}
	h.Set(f.WebhookHeaderName, f.WebhookSecret)
	if !r.VerifyWebhook([]byte(`{"x":1}`), h) {
		t.Fatal("webhook verification blocked by an open transfer circuit")
	}
	if _, err := r.NormalizeWebhook([]byte(`{"x":1}`)); err != nil {
		t.Fatalf("normalization blocked: %v", err)
	}
	// Reconciliation capabilities use their own breakers and still work.
	f.Transfers["ref"] = &gateway.TransferResult{Provider: "fake", Reference: "ref", Status: gateway.TransferSuccess, RawStatus: "success"}
	if _, err := r.VerifyTransfer(ctx, "ref"); err != nil {
		t.Fatalf("verification blocked by transfer-initiation circuit: %v", err)
	}
}

func TestConcurrentBreakerAccess(t *testing.T) {
	f := gatewaytest.NewFakeProvider()
	r, _ := newResilient(t, f, 5)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = r.VerifyTransfer(context.Background(), "ref")
			_ = r.Breakers().Snapshot()
		}()
	}
	wg.Wait()
}
