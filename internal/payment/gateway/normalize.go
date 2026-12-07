package gateway

import "strings"

// NormalizeTransferStatus maps provider transfer statuses onto canonical
// states while keeping the raw value on the result.
func NormalizeTransferStatus(raw string) TransferStatus {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "success", "successful", "completed", "settled":
		return TransferSuccess
	case "failed", "failure", "declined", "rejected":
		return TransferFailed
	case "reversed", "reversal":
		return TransferReversed
	case "pending", "queued", "otp":
		return TransferPending
	case "processing", "ongoing", "in_progress", "received":
		return TransferProcessing
	default:
		return TransferUnknown
	}
}

// NormalizeDepositStatus maps provider collection statuses onto canonical
// states while keeping the raw value on the record.
func NormalizeDepositStatus(raw string) DepositStatus {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "success", "successful", "completed":
		return DepositSuccess
	case "failed", "failure", "abandoned", "declined":
		return DepositFailed
	case "pending", "ongoing", "processing", "queued":
		return DepositPending
	case "reversed", "reversal":
		return DepositReversed
	default:
		return DepositUnknown
	}
}

// Terminal reports whether a transfer status is final.
func (s TransferStatus) Terminal() bool {
	return s == TransferSuccess || s == TransferFailed || s == TransferReversed
}
