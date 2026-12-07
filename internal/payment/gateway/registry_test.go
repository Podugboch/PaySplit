package gateway_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payment/gateway/gatewaytest"
)

func TestFakeProviderContract(t *testing.T) {
	gatewaytest.Contract(t, gatewaytest.NewFakeProvider())
}

func TestErrorClassification(t *testing.T) {
	cases := []struct {
		status int
		kind   gateway.ErrorKind
	}{
		{http.StatusBadRequest, gateway.ErrInvalidRequest},
		{http.StatusUnprocessableEntity, gateway.ErrInvalidRequest},
		{http.StatusUnauthorized, gateway.ErrAuthentication},
		{http.StatusForbidden, gateway.ErrAuthentication},
		{http.StatusTooManyRequests, gateway.ErrRateLimited},
		{http.StatusRequestTimeout, gateway.ErrTimeout},
		{http.StatusInternalServerError, gateway.ErrAmbiguous},
		{http.StatusBadGateway, gateway.ErrUnavailable},
		{http.StatusServiceUnavailable, gateway.ErrUnavailable},
		{http.StatusGatewayTimeout, gateway.ErrUnavailable},
	}
	for _, c := range cases {
		if got := gateway.ClassifyHTTPStatus(c.status); got != c.kind {
			t.Fatalf("status %d: got %s want %s", c.status, got, c.kind)
		}
	}
}

func TestAmbiguityIsNeverAFailure(t *testing.T) {
	ambiguous := []error{
		&gateway.ProviderError{Kind: gateway.ErrTimeout},
		&gateway.ProviderError{Kind: gateway.ErrAmbiguous},
		&gateway.ProviderError{Kind: gateway.ErrUnavailable},
		&gateway.ProviderError{Kind: gateway.ErrRateLimited},
		gateway.TransportError("fake", "initiate_transfer", context.DeadlineExceeded),
		errors.New("unclassified transport error"),
	}
	for _, err := range ambiguous {
		if !gateway.IsAmbiguous(err) {
			t.Fatalf("%v must be ambiguous", err)
		}
	}
	if gateway.IsAmbiguous(&gateway.ProviderError{Kind: gateway.ErrTerminal}) {
		t.Fatal("terminal failure reported as ambiguous")
	}
	if gateway.IsAmbiguous(nil) {
		t.Fatal("nil error reported as ambiguous")
	}
}

func TestNormalizationPreservesRawMeaning(t *testing.T) {
	cases := map[string]gateway.TransferStatus{
		"success": gateway.TransferSuccess, "pending": gateway.TransferPending,
		"otp": gateway.TransferPending, "failed": gateway.TransferFailed,
		"reversed": gateway.TransferReversed, "processing": gateway.TransferProcessing,
		"weird-provider-state": gateway.TransferUnknown,
	}
	for raw, want := range cases {
		if got := gateway.NormalizeTransferStatus(raw); got != want {
			t.Fatalf("%s: got %s want %s", raw, got, want)
		}
	}
	if gateway.NormalizeDepositStatus("abandoned") != gateway.DepositFailed {
		t.Fatal("deposit status not normalized")
	}
}

func TestRegistryUnsupportedCapability(t *testing.T) {
	f := gatewaytest.NewFakeProvider()
	f.WithoutCapability(gateway.CapVirtualAccounts)
	reg := gateway.NewRegistry("fake")
	if err := reg.Register(f); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.VirtualAccounts("fake"); !errors.Is(err, gateway.ErrUnsupportedCapability) {
		t.Fatalf("got %v", err)
	}
	if _, err := reg.Transfers("fake"); err != nil {
		t.Fatalf("supported capability failed: %v", err)
	}
}
