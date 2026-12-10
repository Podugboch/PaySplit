package dataprotection

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Redaction (Phase 12 acceptance): JSON projections use an ALLOWLIST of
// evidence fields. Anything not listed — including unexpected nested
// fields, account numbers, emails, names, tokens — is dropped, rather
// than relying on a denylist of known sensitive names. Financial
// evidence required downstream (references, amounts, currencies,
// statuses, event types, channels/banks, reason codes) is preserved.

// allowedKeys are normalized (lowercase, underscores removed) allowlist keys.
var allowedKeys = map[string]bool{
	// containers
	"data": true, "payment": true, "transaction": true, "transfer": true,
	"charge": true, "customer": true, "authorization": true, "eventdata": true,
	// evidence
	"event": true, "type": true, "rawtype": true, "id": true, "reference": true,
	"providerreference": true, "transactionreference": true, "paymentreference": true,
	"transfercode": true, "amount": true, "amountkobo": true, "currency": true,
	"status": true, "paidat": true, "createdat": true, "updatedat": true,
	"reason": true, "failurereason": true, "channel": true,
	"receiverbank": true, "senderbank": true, "narration": true,
	"customercode": true, "fee": true, "feekobo": true, "settlementamount": true,
	"eventtype": true, "eventid": true, "sessionid": true,
}

func normalizeKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(k), "_", "")
}

// MaskValue keeps only the last 4 characters of a sensitive string.
func MaskValue(s string) string {
	if len(s) <= 4 {
		return "****"
	}
	return "****" + s[len(s)-4:]
}

// RedactJSON returns an allowlisted evidence projection of a JSON
// document. Invalid JSON is returned as masked free text (never raw).
func RedactJSON(raw []byte) []byte {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return []byte(RedactString(string(raw)))
	}
	out, err := json.Marshal(projectValue(v))
	if err != nil {
		return []byte(RedactString(string(raw)))
	}
	return out
}

func projectValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if !allowedKeys[normalizeKey(k)] {
				continue // allowlist: drop everything else, incl. nested surprises
			}
			out[k] = projectValue(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = projectValue(t[i])
		}
		return out
	default:
		return v
	}
}

var (
	emailRe       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	bearerRe      = regexp.MustCompile(`(?i)(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}`)
	longTokenRe   = regexp.MustCompile(`\b[A-Za-z0-9_\-]{40,}\b`)
	digitRunRe    = regexp.MustCompile(`\b\d{9,}\b`)
	secretFieldRe = regexp.MustCompile(`(?i)(password|secret|token|api[_-]?key|authorization)["']?\s*[:=]\s*["']?[^\s"',}]{4,}`)
)

// RedactString masks sensitive shapes in free text (errors, logs).
// Output is truncated to a bounded length to avoid persisting provider
// bodies wholesale in error columns.
func RedactString(s string) string {
	s = secretFieldRe.ReplaceAllString(s, "$1: [redacted]")
	s = bearerRe.ReplaceAllString(s, "$1 [redacted]")
	s = emailRe.ReplaceAllString(s, "[email redacted]")
	s = longTokenRe.ReplaceAllString(s, "[token redacted]")
	s = digitRunRe.ReplaceAllStringFunc(s, func(m string) string { return MaskValue(m) })
	const maxLen = 512
	if len(s) > maxLen {
		s = s[:maxLen] + "…[truncated]"
	}
	return s
}
