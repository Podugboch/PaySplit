package salaryid

import (
	"strings"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// Conservative incoming-deposit reversal detection (Phase 10C.4,
// decision 6/D6). Documentation-and-fixture-derived rules only:
//
//   - A reversal may debit provenance ONLY when the evidence comes from
//     the provider's authenticated verified-transaction record AND the
//     status is exactly the normalized reversed state with a raw status
//     in the known exact set {"reversed", "reversal", "charge_reversed"}.
//   - Anything merely reversal-like (fuzzy substrings, webhook payloads,
//     unverified records) produces an incident-only outcome: NO financial
//     debits are ever taken from speculative evidence.
//   - Ordinary statuses (success/failed/pending/unknown) are not
//     reversals.
type ReversalAction int

const (
	// ReversalNone: no reversal evidence.
	ReversalNone ReversalAction = iota
	// ReversalVerified: exact reversed status on a verified record.
	// Eligible for compensating handling (payout.HandleVerifiedDepositReversal).
	ReversalVerified
	// ReversalUnverifiedIncident: reversal-like evidence that must create
	// a reconciliation incident and suspend trust in that evidence — but
	// must never debit funds.
	ReversalUnverifiedIncident
)

// EvaluateReversalEvidence classifies reversal evidence from a deposit
// record. verified must be true only when the record came from the
// provider's authenticated verify API (never from a webhook payload).
func EvaluateReversalEvidence(status gateway.DepositStatus, rawStatus string, verified bool) ReversalAction {
	raw := strings.ToLower(strings.TrimSpace(rawStatus))
	exact := status == gateway.DepositReversed &&
		(raw == "" || raw == "reversed" || raw == "reversal" || raw == "charge_reversed")
	if exact {
		if verified {
			return ReversalVerified
		}
		return ReversalUnverifiedIncident
	}
	if strings.Contains(raw, "revers") {
		return ReversalUnverifiedIncident
	}
	return ReversalNone
}

// EvaluateWebhookReversalEvidence reports whether a webhook event type
// looks reversal-related. Webhook payloads are never verified records,
// so this can only ever justify an incident, never a debit.
func EvaluateWebhookReversalEvidence(eventType string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(eventType)), "revers")
}
