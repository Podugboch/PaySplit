package gateway_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/resilience"
)

// Phase 17 taxonomy: authentication/invalid/business errors must not
// trip breakers; availability/rate-limit/ambiguous/malformed must.
func TestPhase17BreakerTaxonomy(t *testing.T) {
	cases := []struct {
		name string
		err  error
		trip bool
	}{
		{"auth", &gateway.ProviderError{Kind: gateway.ErrAuthentication}, false},
		{"invalid", &gateway.ProviderError{Kind: gateway.ErrInvalidRequest}, false},
		{"terminal", &gateway.ProviderError{Kind: gateway.ErrTerminal}, false},
		{"insufficient", &gateway.ProviderError{Kind: gateway.ErrInsufficientFunding}, false},
		{"unsupported", &gateway.ProviderError{Kind: gateway.ErrUnsupported}, false},
		{"unavailable", &gateway.ProviderError{Kind: gateway.ErrUnavailable}, true},
		{"ratelimit", &gateway.ProviderError{Kind: gateway.ErrRateLimited}, true},
		{"timeout", &gateway.ProviderError{Kind: gateway.ErrTimeout}, true},
		{"ambiguous", &gateway.ProviderError{Kind: gateway.ErrAmbiguous}, true},
		{"malformed-plain", errors.New("decode: invalid character"), true},
	}
	for _, tc := range cases {
		// Drive 3 failures through a threshold-2 breaker; state must
		// open only for availability-class errors.
		rp := gateway.NewResilientProvider(&failProvider{err: tc.err}, gateway.ResilientConfig{
			BreakerFailureThreshold: 2, BreakerSuccessThreshold: 1,
			BreakerRecoveryPeriod: 0, BreakerHalfOpenMax: 1,
			RetryMaxAttempts: 1, RetryInitialDelay: time.Millisecond, RetryMaxDelay: time.Millisecond,
		}, resilience.NewMetrics(), nil)
		for i := 0; i < 3; i++ {
			_, _ = rp.VerifyTransfer(context.Background(), "ref")
		}
		open := rp.BreakerState(gateway.OpTransferVerification) != resilience.StateClosed
		if open != tc.trip {
			t.Fatalf("%s: breaker open=%v want %v", tc.name, open, tc.trip)
		}
	}
}

type failProvider struct {
	gateway.TransferService
	err error
}

func (f *failProvider) Name() string { return "failtax" }
func (f *failProvider) Capabilities() gateway.Capabilities {
	return gateway.Capabilities{gateway.CapTransferVerification: true}
}
func (f *failProvider) VerifyTransfer(context.Context, string) (*gateway.TransferResult, error) {
	return nil, f.err
}
