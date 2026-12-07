package salaryid

import (
	"testing"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

func TestEvaluateReversalEvidence(t *testing.T) {
	cases := []struct {
		name     string
		status   gateway.DepositStatus
		raw      string
		verified bool
		want     ReversalAction
	}{
		{"exact verified", gateway.DepositReversed, "reversed", true, ReversalVerified},
		{"exact verified upper", gateway.DepositReversed, "REVERSED", true, ReversalVerified},
		{"exact verified reversal word", gateway.DepositReversed, "reversal", true, ReversalVerified},
		{"exact unverified is incident", gateway.DepositReversed, "reversed", false, ReversalUnverifiedIncident},
		{"fuzzy verified is incident only", gateway.DepositUnknown, "partially_reversed_payout", true, ReversalUnverifiedIncident},
		{"narration-like raw is incident", gateway.DepositUnknown, "reversal of salary", true, ReversalUnverifiedIncident},
		{"success is none", gateway.DepositSuccess, "success", true, ReversalNone},
		{"failed is none", gateway.DepositFailed, "failed", true, ReversalNone},
		{"pending is none", gateway.DepositPending, "pending", false, ReversalNone},
		{"empty is none", gateway.DepositUnknown, "", true, ReversalNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := EvaluateReversalEvidence(tc.status, tc.raw, tc.verified); got != tc.want {
				t.Fatalf("EvaluateReversalEvidence(%s,%q,%v)=%d want %d", tc.status, tc.raw, tc.verified, got, tc.want)
			}
		})
	}
}

func TestEvaluateWebhookReversalEvidence(t *testing.T) {
	if !EvaluateWebhookReversalEvidence("charge.reversed") {
		t.Fatal("charge.reversed should be reversal-like")
	}
	if EvaluateWebhookReversalEvidence("charge.success") {
		t.Fatal("charge.success must not be reversal-like")
	}
}
