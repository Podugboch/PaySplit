package kyc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Official Bytid API (https://www.bytid.com/docs):
//   - Base URL: https://api.bytid.com/v1
//   - Auth: Authorization: Bearer uvk_test_… (sandbox) / uvk_live_… (live)
//   - POST /identity/bvn, /identity/nin            (lookups)
//   - POST /identity/bvn/face-match, /identity/nin/face-match
//     (selfie_image OR liveness_session_id)
//   - POST /liveness/sessions, GET /liveness/sessions/{id},
//     POST /liveness/sessions/{id}/simulate (sandbox only)
//   - GET /verifications/{id}, GET /verifications?reference=…
//   - POST /kyc/requests (hosted verification links)
// Every response uses {success,data,request_id}; a completed check returns
// HTTP 200 with data.status verified|not_found|failed, so callers must decide
// on data.status, not the HTTP code.

// BytidError is a provider API error. Message is provider-supplied text; the
// KYC service deliberately never surfaces or logs it (it could echo identity
// data), it only branches on Code/StatusCode.
type BytidError struct {
	StatusCode int
	Code       string
	Message    string
	RequestID  string
	// RetryAfterSeconds is populated for 429 rate_limited responses.
	RetryAfterSeconds int
}

func (e *BytidError) Error() string {
	return fmt.Sprintf("bytid: %s (%d)", e.Code, e.StatusCode)
}

// ErrSandboxOnly is returned when a sandbox-only operation (liveness simulate)
// is attempted with a live key or vice versa.
var ErrSandboxOnly = errors.New("bytid: operation is only available with a sandbox (uvk_test_) key or not available")

// VerificationRequest is one identity check to send to Bytid. Exactly one of
// SelfieImage / LivenessSessionID may be set for face-match endpoints.
type VerificationRequest struct {
	IDNumber          string
	FirstName         string
	LastName          string
	DOB               string
	Reference         string
	SelfieImage       string
	LivenessSessionID string
}

type verificationRequestJSON struct {
	IDNumber          string `json:"id_number"`
	FirstName         string `json:"first_name,omitempty"`
	LastName          string `json:"last_name,omitempty"`
	DOB               string `json:"dob,omitempty"`
	Reference         string `json:"reference,omitempty"`
	SelfieImage       string `json:"selfie_image,omitempty"`
	LivenessSessionID string `json:"liveness_session_id,omitempty"`
	// include_photo is intentionally never sent: PaySplit does not need the
	// registry photo and must not receive or store biometric data needlessly.
}

// FaceMatch is Bytid's face-match outcome on face-match services.
type FaceMatch struct {
	Status   string   `json:"status"` // matched | not_matched | unavailable
	Score    *float64 `json:"score,omitempty"`
	Liveness string   `json:"liveness,omitempty"` // passed | not_checked
	Reason   string   `json:"reason,omitempty"`
}

// DuplicateCheck is Bytid's duplicate-face outcome (only when enabled on the
// Bytid account and a liveness session was used).
type DuplicateCheck struct {
	Status string `json:"status"` // clear | returning | other_id | flagged
}

// Identity is the normalized result of a Bytid check. Raw identity numbers are
// never returned by Bytid (id_number is masked) and are never stored here; the
// nested record is reduced to the demographic fields PaySplit may audit.
type Identity struct {
	ProviderID     string // Bytid verification id
	Reference      string
	Status         string // verified | not_found | failed
	Type           string
	Service        string
	MaskedIDNumber string
	FirstName      string
	MiddleName     string
	LastName       string
	FullName       string
	DOB            string
	Phone          string
	Gender         string
	FieldMatches   map[string]*bool
	FaceMatch      *FaceMatch
	DuplicateCheck *DuplicateCheck
	AmountCharged  float64
}

// LivenessSession is Bytid's hosted liveness (anti-spoof) session.
type LivenessSession struct {
	ID                   string   `json:"id"`
	Reference            string   `json:"reference"`
	Environment          string   `json:"environment"`
	Status               string   `json:"status"` // pending | passed | failed | expired
	Live                 bool     `json:"live"`
	Score                *float64 `json:"score,omitempty"`
	Reasons              []string `json:"reasons,omitempty"`
	Attempts             int      `json:"attempts"`
	MaxAttempts          int      `json:"max_attempts"`
	UsableForFaceMatch   bool     `json:"usable_for_face_match"`
	UsedByVerificationID *string  `json:"used_by_verification_id,omitempty"`
	URL                  string   `json:"url,omitempty"`
	RedirectURL          string   `json:"redirect_url,omitempty"`
	ExpiresAt            string   `json:"expires_at,omitempty"`
	CompletedAt          *string  `json:"completed_at,omitempty"`
	AmountCharged        float64  `json:"amount_charged"`
}

// CreateLivenessRequest creates a hosted liveness session.
type CreateLivenessRequest struct {
	Reference   string
	RedirectURL string // optional https URL Bytid redirects the user to
}

// VerificationLink is Bytid's hosted KYC link (POST /kyc/requests). PaySplit's
// client can create/retrieve links; the default PaySplit flow uses liveness
// sessions + face-match instead (see docs/KYC_PROVIDER_MIGRATION.md).
type VerificationLink struct {
	ID            string   `json:"id"`
	Reference     string   `json:"reference"`
	Status        string   `json:"status"`
	Outcome       *string  `json:"outcome,omitempty"`
	URL           string   `json:"url,omitempty"`
	IDTypes       []string `json:"id_types,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	CompletedAt   *string  `json:"completed_at,omitempty"`
	AmountCharged float64  `json:"amount_charged"`
}

// Provider is the KYC provider contract the service depends on. BytidClient is
// the production implementation; unit tests may substitute fakes.
type Provider interface {
	Enabled() bool
	VerifyNIN(ctx context.Context, req VerificationRequest) (*Identity, error)
	VerifyBVN(ctx context.Context, req VerificationRequest) (*Identity, error)
	VerifyNINFaceMatch(ctx context.Context, req VerificationRequest) (*Identity, error)
	VerifyBVNFaceMatch(ctx context.Context, req VerificationRequest) (*Identity, error)
	CreateLivenessSession(ctx context.Context, req CreateLivenessRequest) (*LivenessSession, error)
	GetLivenessSession(ctx context.Context, id string) (*LivenessSession, error)
	SimulateLivenessSession(ctx context.Context, id, outcome, face string) (*LivenessSession, error)
	GetVerification(ctx context.Context, id string) (*Identity, error)
	GetVerificationByReference(ctx context.Context, reference string) (*Identity, error)
	CreateVerificationLink(ctx context.Context, reference, customerName, customerEmail, redirectURL string, idTypes []string) (*VerificationLink, error)
	GetVerificationLink(ctx context.Context, id string) (*VerificationLink, error)
}

// BytidClient calls the Bytid API.
type BytidClient struct {
	baseURL string
	apiKey  string
	http    *http.Client
	// maxAttempts and backoff are fields (not constants) so tests can shrink
	// them; production defaults are set by NewBytidClient.
	maxAttempts int
	backoff     []time.Duration
}

// NewBytidClient builds a Bytid client. An empty API key disables it.
func NewBytidClient(baseURL, apiKey string, httpClient *http.Client) *BytidClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 25 * time.Second}
	}
	return &BytidClient{
		baseURL:     strings.TrimRight(baseURL, "/"),
		apiKey:      apiKey,
		http:        httpClient,
		maxAttempts: 3,
		backoff:     []time.Duration{150 * time.Millisecond, 450 * time.Millisecond},
	}
}

// Enabled reports whether an API key is configured.
func (c *BytidClient) Enabled() bool { return c != nil && c.apiKey != "" }

// IsSandbox reports whether the configured key is a sandbox (uvk_test_) key.
func (c *BytidClient) IsSandbox() bool { return c != nil && strings.HasPrefix(c.apiKey, "uvk_test_") }

type bytidEnvelope struct {
	Success   bool            `json:"success"`
	Data      json.RawMessage `json:"data"`
	RequestID string          `json:"request_id"`
	Error     *bytidErrorBody `json:"error"`
}

type bytidErrorBody struct {
	Code    string          `json:"code"`
	Message string          `json:"message"`
	Details json.RawMessage `json:"details"`
}

func (c *BytidClient) do(ctx context.Context, method, path string, body any, out any) error {
	if !c.Enabled() {
		return ErrNotConfigured
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("bytid: encode request: %w", err)
		}
	}
	attempts := c.maxAttempts
	if attempts < 1 {
		attempts = 1
	}
	requestID := uuid.NewString()
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			delay := 150 * time.Millisecond
			if attempt-1 < len(c.backoff) {
				delay = c.backoff[attempt-1]
			}
			select {
			case <-ctx.Done():
				return lastErrOr(ctxErr(ctx), lastErr)
			case <-time.After(delay):
			}
		}
		err, retryable := c.doOnce(ctx, method, path, payload, requestID, out)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable {
			return err
		}
	}
	return lastErr
}

func ctxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("bytid: request timed out")
	}
	return errors.New("bytid: request failed")
}

func lastErrOr(fallback, last error) error {
	if last != nil {
		return last
	}
	return fallback
}

// doOnce performs one attempt. The boolean reports whether retrying with the
// same reference/body is safe: transport failures, 429 and 5xx are retryable;
// other 4xx are terminal. Retrying a check reuses the same reference, which
// Bytid treats idempotently (409 duplicate_reference instead of a second
// charge) — see verify().
func (c *BytidClient) doOnce(ctx context.Context, method, path string, payload []byte, requestID string, out any) (error, bool) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader) // #nosec G704 -- baseURL is operator config validated at startup (prod HTTPS + host allowlist + safe dialer, Phase 17)
	if err != nil {
		return fmt.Errorf("bytid: build request: %w", err), false
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Request-Id", requestID)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req) // #nosec G704 -- see NewRequestWithContext justification above; client is the production-hardened provider client
	if err != nil {
		// Never wrap the underlying *url.Error: it embeds the request URL.
		// (Bytid identity numbers travel in the JSON body, but keep the same
		// fail-safe discipline as the previous provider.)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("bytid: request timed out"), true
		}
		return errors.New("bytid: request failed"), true
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("bytid: read response: %w", err), true
	}

	var env bytidEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("bytid: decode response: %w", err), resp.StatusCode >= 500
	}
	if !env.Success || env.Error != nil {
		be := &BytidError{StatusCode: resp.StatusCode, RequestID: env.RequestID}
		if env.Error != nil {
			be.Code = env.Error.MessageCode()
			be.Message = env.Error.Message
			be.RetryAfterSeconds = parseRetryAfter(env.Error.Details)
		}
		if be.Code == "" {
			be.Code = fmt.Sprintf("http_%d", resp.StatusCode)
		}
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return be, retryable
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("bytid: decode response data: %w", err), false
		}
	}
	return nil, false
}

func (e *bytidErrorBody) MessageCode() string { return e.Code }

func parseRetryAfter(details json.RawMessage) int {
	if len(details) == 0 {
		return 0
	}
	var obj struct {
		RetryAfterSeconds int `json:"retry_after_seconds"`
	}
	if err := json.Unmarshal(details, &obj); err == nil {
		return obj.RetryAfterSeconds
	}
	return 0
}

// identityWire is Bytid's verification object.
type identityWire struct {
	ID             string           `json:"id"`
	Reference      string           `json:"reference"`
	Type           string           `json:"type"`
	Service        string           `json:"service"`
	Status         string           `json:"status"`
	MaskedIDNumber string           `json:"id_number"`
	FieldMatches   map[string]*bool `json:"field_matches"`
	FaceMatch      *FaceMatch       `json:"face_match"`
	DuplicateCheck *DuplicateCheck  `json:"duplicate_check"`
	AmountCharged  float64          `json:"amount_charged"`
	Data           map[string]any   `json:"data"`
}

func (w *identityWire) toIdentity() *Identity {
	id := &Identity{
		ProviderID:     w.ID,
		Reference:      w.Reference,
		Status:         strings.ToLower(w.Status),
		Type:           w.Type,
		Service:        w.Service,
		MaskedIDNumber: w.MaskedIDNumber,
		FieldMatches:   w.FieldMatches,
		FaceMatch:      w.FaceMatch,
		DuplicateCheck: w.DuplicateCheck,
		AmountCharged:  w.AmountCharged,
	}
	if w.Data != nil {
		id.FirstName = firstString(w.Data, "first_name", "firstName")
		id.MiddleName = firstString(w.Data, "middle_name", "middleName")
		id.LastName = firstString(w.Data, "last_name", "lastName")
		id.FullName = firstString(w.Data, "full_name", "fullName")
		id.DOB = firstString(w.Data, "date_of_birth", "dob", "birthdate")
		id.Phone = firstString(w.Data, "phone_number", "phone", "mobile")
		id.Gender = firstString(w.Data, "gender")
	}
	// A face-match/liveness outcome expressed in the nested record (some
	// payloads nest objects) is intentionally not read: only the documented
	// top-level face_match/duplicate_check fields are trusted.
	return id
}

// verify runs one identity check with duplicate-reference recovery: if Bytid
// reports 409 duplicate_reference (a previous attempt with this reference
// already completed), the original result is fetched instead of charging or
// failing again.
func (c *BytidClient) verify(ctx context.Context, path string, req VerificationRequest) (*Identity, error) {
	body := verificationRequestJSON{
		IDNumber:          req.IDNumber,
		FirstName:         req.FirstName,
		LastName:          req.LastName,
		DOB:               req.DOB,
		Reference:         req.Reference,
		SelfieImage:       req.SelfieImage,
		LivenessSessionID: req.LivenessSessionID,
	}
	var wire identityWire
	err := c.do(ctx, http.MethodPost, path, body, &wire)
	if err != nil {
		var be *BytidError
		if errors.As(err, &be) && be.StatusCode == http.StatusConflict && be.Code == "duplicate_reference" && req.Reference != "" {
			return c.GetVerificationByReference(ctx, req.Reference)
		}
		return nil, err
	}
	return wire.toIdentity(), nil
}

// VerifyNIN looks up a National Identification Number.
func (c *BytidClient) VerifyNIN(ctx context.Context, req VerificationRequest) (*Identity, error) {
	return c.verify(ctx, "/identity/nin", req)
}

// VerifyBVN looks up a Bank Verification Number.
func (c *BytidClient) VerifyBVN(ctx context.Context, req VerificationRequest) (*Identity, error) {
	return c.verify(ctx, "/identity/bvn", req)
}

// VerifyNINFaceMatch looks up a NIN and face-matches the selfie or the face
// captured by a passed liveness session against the record photo.
func (c *BytidClient) VerifyNINFaceMatch(ctx context.Context, req VerificationRequest) (*Identity, error) {
	return c.verify(ctx, "/identity/nin/face-match", req)
}

// VerifyBVNFaceMatch looks up a BVN and face-matches as above.
func (c *BytidClient) VerifyBVNFaceMatch(ctx context.Context, req VerificationRequest) (*Identity, error) {
	return c.verify(ctx, "/identity/bvn/face-match", req)
}

// CreateLivenessSession creates a hosted liveness session and returns its URL.
func (c *BytidClient) CreateLivenessSession(ctx context.Context, req CreateLivenessRequest) (*LivenessSession, error) {
	body := map[string]any{}
	if req.Reference != "" {
		body["reference"] = req.Reference
	}
	if req.RedirectURL != "" {
		body["redirect_url"] = req.RedirectURL
	}
	var out LivenessSession
	if err := c.do(ctx, http.MethodPost, "/liveness/sessions", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetLivenessSession retrieves a liveness session by its Bytid id.
func (c *BytidClient) GetLivenessSession(ctx context.Context, id string) (*LivenessSession, error) {
	var out LivenessSession
	if err := c.do(ctx, http.MethodGet, "/liveness/sessions/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SimulateLivenessSession finishes a sandbox liveness session without a
// camera. It is a documented Bytid sandbox-testing feature and refuses to run
// with a live key.
func (c *BytidClient) SimulateLivenessSession(ctx context.Context, id, outcome, face string) (*LivenessSession, error) {
	if c != nil && c.apiKey != "" && !c.IsSandbox() {
		return nil, ErrSandboxOnly
	}
	body := map[string]any{"outcome": outcome}
	if face != "" {
		body["face"] = face
	}
	var out LivenessSession
	if err := c.do(ctx, http.MethodPost, "/liveness/sessions/"+url.PathEscape(id)+"/simulate", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetVerification retrieves one verification (including the record) by id.
func (c *BytidClient) GetVerification(ctx context.Context, id string) (*Identity, error) {
	var wire identityWire
	if err := c.do(ctx, http.MethodGet, "/verifications/"+url.PathEscape(id), nil, &wire); err != nil {
		return nil, err
	}
	return wire.toIdentity(), nil
}

// GetVerificationByReference returns the original result for a reference,
// fetching the full record when only the (record-free) list entry is found.
func (c *BytidClient) GetVerificationByReference(ctx context.Context, reference string) (*Identity, error) {
	var list struct {
		Items []identityWire `json:"items"`
	}
	q := url.Values{}
	q.Set("reference", reference)
	q.Set("per_page", "1")
	if err := c.do(ctx, http.MethodGet, "/verifications?"+q.Encode(), nil, &list); err != nil {
		return nil, err
	}
	if len(list.Items) == 0 {
		return nil, &BytidError{StatusCode: http.StatusNotFound, Code: "not_found", Message: "no verification for reference"}
	}
	item := list.Items[0]
	if item.ID != "" {
		// List entries never include the identity record; fetch the full
		// verification so callers get field_matches/face_match authoritatively.
		if full, err := c.GetVerification(ctx, item.ID); err == nil && full != nil && (full.Status != "" || full.FaceMatch != nil) {
			return full, nil
		}
	}
	return item.toIdentity(), nil
}

// CreateVerificationLink creates a Bytid hosted verification link.
func (c *BytidClient) CreateVerificationLink(ctx context.Context, reference, customerName, customerEmail, redirectURL string, idTypes []string) (*VerificationLink, error) {
	body := map[string]any{}
	if reference != "" {
		body["reference"] = reference
	}
	if customerName != "" {
		body["customer_name"] = customerName
	}
	if customerEmail != "" {
		body["customer_email"] = customerEmail
	}
	if redirectURL != "" {
		body["redirect_url"] = redirectURL
	}
	if len(idTypes) > 0 {
		body["id_types"] = idTypes
	}
	var out VerificationLink
	if err := c.do(ctx, http.MethodPost, "/kyc/requests", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetVerificationLink retrieves a Bytid hosted verification link.
func (c *BytidClient) GetVerificationLink(ctx context.Context, id string) (*VerificationLink, error) {
	var out VerificationLink
	if err := c.do(ctx, http.MethodGet, "/kyc/requests/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
