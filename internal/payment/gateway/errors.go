package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// ErrorKind classifies provider failures for retry and failover decisions.
type ErrorKind string

// Error kinds. Only ErrTerminal is a confirmed payment failure; everything
// ambiguous must be verified before funds or state are released.
const (
	ErrInvalidRequest      ErrorKind = "invalid_request"
	ErrAuthentication      ErrorKind = "authentication"
	ErrUnsupported         ErrorKind = "unsupported"
	ErrInsufficientFunding ErrorKind = "insufficient_funding"
	ErrRateLimited         ErrorKind = "rate_limited"
	ErrUnavailable         ErrorKind = "provider_unavailable"
	ErrTimeout             ErrorKind = "network_timeout"
	ErrTerminal            ErrorKind = "terminal_failure"
	ErrAmbiguous           ErrorKind = "ambiguous_outcome"
	// ErrCircuitOpen marks a call rejected locally by an open circuit
	// breaker. The provider was never contacted, so no financial submission
	// occurred. ResilientProvider keeps ErrUnavailable for compatibility and
	// instead sets PreSubmission; both are recognised by IsPreSubmission.
	ErrCircuitOpen ErrorKind = "circuit_open"
)

// ProviderError is the canonical error returned by adapters.
type ProviderError struct {
	Provider   string    `json:"provider"`
	Operation  string    `json:"operation"`
	Kind       ErrorKind `json:"kind"`
	StatusCode int       `json:"status_code,omitempty"`
	RawStatus  string    `json:"raw_status,omitempty"`
	Message    string    `json:"message,omitempty"`
	// RetryAfter is the provider-requested delay, when documented.
	RetryAfter time.Duration `json:"retry_after,omitempty"`
	// PreSubmission is true when the error was produced locally before any
	// provider call (for example an open circuit breaker). Such errors are
	// authoritative proof that no financial submission occurred, unlike
	// transport errors which may happen after submission.
	PreSubmission bool  `json:"pre_submission,omitempty"`
	Err           error `json:"-"`
}

// Error implements error.
func (e *ProviderError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s %s: %s: %v", e.Provider, e.Operation, e.Kind, e.Err)
	}
	return fmt.Sprintf("%s %s: %s: %s", e.Provider, e.Operation, e.Kind, e.Message)
}

// Unwrap exposes the underlying error.
func (e *ProviderError) Unwrap() error { return e.Err }

// Ambiguous reports whether the provider outcome is unknown. Such errors must
// never be treated as confirmed failures. A pre-submission rejection (local
// circuit-breaker refusal) is never ambiguous: nothing was sent.
func (e *ProviderError) Ambiguous() bool {
	if e.PreSubmission || e.Kind == ErrCircuitOpen {
		return false
	}
	return e.Kind == ErrAmbiguous || e.Kind == ErrTimeout || e.Kind == ErrUnavailable || e.Kind == ErrRateLimited
}

// PreSubmissionRejection reports whether err proves no provider call was made.
func (e *ProviderError) PreSubmissionRejection() bool {
	return e != nil && (e.PreSubmission || e.Kind == ErrCircuitOpen)
}

// Retryable reports whether a retry could be safe. Financial writes are only
// retried when the provider documents idempotency for the operation.
func (e *ProviderError) Retryable() bool {
	return e.Kind == ErrRateLimited || e.Kind == ErrUnavailable || e.Kind == ErrTimeout
}

// AsProviderError extracts a ProviderError from an error chain.
func AsProviderError(err error) (*ProviderError, bool) {
	var pe *ProviderError
	ok := errors.As(err, &pe)
	return pe, ok
}

// IsPreSubmission reports whether err was produced locally before any
// provider call, proving no financial submission occurred.
func IsPreSubmission(err error) bool {
	if err == nil {
		return false
	}
	if pe, ok := AsProviderError(err); ok {
		return pe.PreSubmissionRejection()
	}
	return false
}

// IsAmbiguous reports whether err leaves the provider outcome unknown.
func IsAmbiguous(err error) bool {
	if err == nil {
		return false
	}
	if pe, ok := AsProviderError(err); ok {
		return pe.Ambiguous()
	}
	// Unknown errors are assumed ambiguous: never release funds on them.
	return true
}

// ClassifyHTTPStatus maps an HTTP status to an error kind.
func ClassifyHTTPStatus(status int) ErrorKind {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ErrAuthentication
	case status == http.StatusTooManyRequests:
		return ErrRateLimited
	case status == http.StatusRequestTimeout:
		return ErrTimeout
	case status >= 500:
		return ErrAvailableOrAmbiguous(status)
	case status >= 400:
		return ErrInvalidRequest
	default:
		return ErrInvalidRequest
	}
}

// ErrAvailableOrAmbiguous maps 5xx responses: the request may have been
// processed before the failure, so it is ambiguous unless the provider
// documents otherwise.
func ErrAvailableOrAmbiguous(status int) ErrorKind {
	if status == http.StatusServiceUnavailable || status == http.StatusBadGateway || status == http.StatusGatewayTimeout {
		return ErrUnavailable
	}
	return ErrAmbiguous
}

// HTTPError builds a ProviderError from a non-2xx response.
func HTTPError(provider, operation string, status int, rawStatus, message string) *ProviderError {
	return &ProviderError{Provider: provider, Operation: operation, Kind: ClassifyHTTPStatus(status),
		StatusCode: status, RawStatus: rawStatus, Message: message}
}

// TransportError builds a ProviderError from a network failure. Timeouts and
// connection failures are ambiguous: the request may have reached the provider.
func TransportError(provider, operation string, err error) *ProviderError {
	kind := ErrAmbiguous
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		kind = ErrTimeout
	}
	return &ProviderError{Provider: provider, Operation: operation, Kind: kind, Err: err}
}

// UnsupportedError reports a provider capability the adapter does not support.
func UnsupportedError(provider, operation string) *ProviderError {
	return &ProviderError{Provider: provider, Operation: operation, Kind: ErrUnsupported,
		Message: "operation is not supported by this provider"}
}

// TerminalError reports an authoritative provider rejection.
func TerminalError(provider, operation, rawStatus, message string) *ProviderError {
	return &ProviderError{Provider: provider, Operation: operation, Kind: ErrTerminal,
		RawStatus: rawStatus, Message: message}
}

// InsufficientFundingError reports an empty provider balance.
func InsufficientFundingError(provider, operation, message string) *ProviderError {
	return &ProviderError{Provider: provider, Operation: operation, Kind: ErrInsufficientFunding,
		Message: message}
}
