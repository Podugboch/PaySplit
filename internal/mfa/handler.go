package mfa

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// SessionIssuer issues a durable session + tokens after a completed
// pre-auth MFA stage (implemented by auth.Service via app wiring).
type SessionIssuer interface {
	IssueMFASession(ctx context.Context, userID uuid.UUID, authTime time.Time, method string, factorID *uuid.UUID, userAgent, ip, deviceRaw string) (MFASession, error)
}

// MFASession is the issuer's token bundle.
type MFASession struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
	DeviceRaw    string
}

// Handler exposes MFA endpoints.
type Handler struct {
	svc    *Service
	wa     *WebAuthnService
	issuer SessionIssuer
}

// NewHandler builds the MFA handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// SetWebAuthn wires WebAuthn ceremonies (nil = endpoints fail closed 503).
func (h *Handler) SetWebAuthn(wa *WebAuthnService) { h.wa = wa }

// SetIssuer wires post-MFA session issuance for pre-auth completion.
func (h *Handler) SetIssuer(i SessionIssuer) { h.issuer = i }

// Routes mounts authenticated MFA endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/auth/mfa/factors", h.listFactors)
	r.Post("/auth/mfa/enroll-totp", h.enrollBegin)
	r.Post("/auth/mfa/enroll-totp/verify", h.enrollVerify)
	r.Post("/auth/mfa/recovery-codes/regenerate", h.regenerateRecovery)
	r.Post("/auth/mfa/verify-totp", h.verifyTOTP)
	r.Post("/auth/mfa/verify-recovery", h.verifyRecovery)
	r.Post("/auth/mfa/stepup/initiate", h.stepUpInitiate)
	r.Post("/auth/mfa/stepup/complete", h.stepUpComplete)
	r.Delete("/auth/mfa/factors/{id}", h.revokeFactor)
	r.Post("/auth/mfa/webauthn/registration/options", h.waRegOptions)
	r.Post("/auth/mfa/webauthn/registration/complete", h.waRegComplete)
	r.Post("/auth/mfa/webauthn/authentication/options", h.waAuthOptions)
	r.Post("/auth/mfa/webauthn/authentication/complete", h.waAuthComplete)
}

// PreauthRoutes mounts unauthenticated multi-stage-login completion
// endpoints (rate-limited by the caller group). They accept only a
// durable pre-auth challenge; they never issue sessions on password
// alone. Mounted under /auth alongside the password login routes.
func (h *Handler) PreauthRoutes(r chi.Router) {
	r.Post("/mfa/login/complete-totp", h.loginCompleteTOTP)
	r.Post("/mfa/login/complete-recovery", h.loginCompleteRecovery)
	r.Post("/mfa/login/enroll-totp", h.loginEnrollBegin)
	r.Post("/mfa/login/enroll-totp/verify", h.loginEnrollVerify)
	r.Post("/mfa/preauth/webauthn/options", h.waPreauthOptions)
	r.Post("/mfa/preauth/webauthn/complete", h.waPreauthComplete)
}

func writeMFErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrReplay), errors.Is(err, ErrFactorNotActive):
		httpx.Error(w, http.StatusUnauthorized, "invalid_code", "The provided code is invalid.")
	case errors.Is(err, ErrChallenge), errors.Is(err, ErrEnrollExpired):
		httpx.Error(w, http.StatusBadRequest, "invalid_challenge", "The challenge is invalid, expired or already used.")
	case errors.Is(err, ErrFactorRevoked), errors.Is(err, ErrNoFactor):
		httpx.Error(w, http.StatusBadRequest, "factor_unavailable", "That factor is not available.")
	case errors.Is(err, ErrLastFactor):
		httpx.Error(w, http.StatusConflict, "last_factor", "You cannot remove the last authentication factor required for your role.")
	case errors.Is(err, ErrAssurance):
		httpx.Error(w, http.StatusForbidden, "step_up_required", "Fresh authentication evidence is required.")
	case errors.Is(err, ErrWebAuthnDisabled):
		httpx.Error(w, http.StatusServiceUnavailable, "webauthn_unavailable", "Passkeys are not configured on this deployment.")
	case errors.Is(err, ErrCloneDetection):
		httpx.Error(w, http.StatusUnauthorized, "invalid_code", "The provided code is invalid.")
	case errors.Is(err, database.ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "not_found", "Resource not found.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not process the request.")
	}
}

func sessionOf(r *http.Request) (uuid.UUID, int64) {
	if p, ok := middleware.PrincipalFrom(r.Context()); ok {
		return p.SessionID, p.TokenVersion
	}
	return uuid.Nil, 0
}

func (h *Handler) listFactors(w http.ResponseWriter, r *http.Request) {
	uid := middleware.UserID(r.Context())
	factors, err := h.svc.ListFactors(r.Context(), uid)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": factors})
}

type enrollRequest struct {
	Label           string `json:"label"`
	CurrentPassword string `json:"current_password"`
	EnrollmentGrant string `json:"enrollment_grant,omitempty"`
}

func (h *Handler) enrollBegin(w http.ResponseWriter, r *http.Request) {
	var req enrollRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	uid := middleware.UserID(r.Context())
	// Enrollment gate: password re-entry always. If an active factor
	// already exists, fresh strong authentication (<=15m) is also
	// required (adding factors is a sensitive change). Bootstrap
	// (no active factor) relies on password re-entry — documented
	// trust assumption; activation is audited + notified.
	if req.CurrentPassword == "" {
		httpx.Validation(w, map[string]string{"current_password": "Current password is required to enroll a factor."})
		return
	}
	ok, err := h.svc.VerifyPassword(r.Context(), uid, req.CurrentPassword)
	if err != nil || !ok {
		httpx.Error(w, http.StatusUnauthorized, "invalid_code", "The provided code is invalid.")
		return
	}
	has, err := h.svc.HasActiveFactor(r.Context(), uid)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	if has {
		sid, _ := sessionOf(r)
		fresh, ferr := h.svc.AssuranceFresh(r.Context(), sid, StepUpFreshness, false)
		if ferr != nil || !fresh {
			httpx.Error(w, http.StatusForbidden, "step_up_required", "Fresh step-up authentication is required to add factors.")
			return
		}
	} else {
		// Privileged first-factor enrollment additionally requires a
		// migrator-issued enrollment grant (R-45): password possession
		// alone must not enroll an attacker-controlled factor.
		if required, rerr := h.svc.EnrollmentGrantRequired(r.Context(), uid); rerr != nil {
			writeMFErr(w, rerr)
			return
		} else if required {
			valid, verr := h.svc.ValidateEnrollmentGrant(r.Context(), uid, req.EnrollmentGrant)
			if verr != nil || !valid {
				httpx.Error(w, http.StatusUnauthorized, "invalid_code", "The provided code is invalid.")
				return
			}
		}
	}
	factorID, uri, err := h.svc.BeginTOTPEnrollment(r.Context(), uid, req.Label)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"factor_id": factorID.String(), "otpauth_uri": uri,
		"status": "pending", "expires_in_seconds": int(EnrollmentTTL.Seconds()),
		"note": "Scan or enter this secret in your authenticator app, then verify. The secret is shown only here.",
	}})
}

type enrollVerifyRequest struct {
	FactorID        string `json:"factor_id"`
	Code            string `json:"code"`
	EnrollmentGrant string `json:"enrollment_grant,omitempty"`
}

func (h *Handler) enrollVerify(w http.ResponseWriter, r *http.Request) {
	var req enrollVerifyRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	fid, err := uuid.Parse(req.FactorID)
	if err != nil || req.Code == "" {
		httpx.Validation(w, map[string]string{"code": "factor_id and code are required."})
		return
	}
	uid := middleware.UserID(r.Context())
	var codes []string
	if required, rerr := h.svc.EnrollmentGrantRequired(r.Context(), uid); rerr != nil {
		writeMFErr(w, rerr)
		return
	} else if required {
		codes, err = h.svc.ActivateTOTPEnrollmentWithGrant(r.Context(), uid, fid, req.Code, time.Time{}, req.EnrollmentGrant)
	} else {
		codes, err = h.svc.ActivateTOTPEnrollment(r.Context(), uid, fid, req.Code, time.Time{})
	}
	if err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"activated": true, "recovery_codes": codes,
		"note": "Store these safely. Recovery codes are shown only once.",
	}})
}

func (h *Handler) regenerateRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := httpx.Decode(w, r, &req); err != nil || req.CurrentPassword == "" {
		httpx.Validation(w, map[string]string{"current_password": "Current password is required."})
		return
	}
	uid := middleware.UserID(r.Context())
	ok, err := h.svc.VerifyPassword(r.Context(), uid, req.CurrentPassword)
	if err != nil || !ok {
		httpx.Error(w, http.StatusUnauthorized, "invalid_code", "The provided code is invalid.")
		return
	}
	sid, _ := sessionOf(r)
	fresh, ferr := h.svc.AssuranceFresh(r.Context(), sid, StepUpFreshness, false)
	if ferr != nil || !fresh {
		httpx.Error(w, http.StatusForbidden, "step_up_required", "Fresh step-up authentication is required.")
		return
	}
	codes, err := h.svc.RegenerateRecoveryCodes(r.Context(), uid)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"recovery_codes": codes, "note": "Previous codes no longer work. Store these safely; shown only once.",
	}})
}

type verifyRequest struct {
	FactorID string `json:"factor_id"`
	Code     string `json:"code"`
}

func (h *Handler) verifyTOTP(w http.ResponseWriter, r *http.Request) {
	var req verifyRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	fid, err := uuid.Parse(req.FactorID)
	if err != nil || req.Code == "" {
		httpx.Validation(w, map[string]string{"code": "factor_id and code are required."})
		return
	}
	uid := middleware.UserID(r.Context())
	if err := h.svc.VerifyTOTP(r.Context(), uid, fid, req.Code, time.Time{}); err != nil {
		writeMFErr(w, err)
		return
	}
	if sid, _ := sessionOf(r); sid != uuid.Nil {
		_ = h.svc.UpgradeAssurance(r.Context(), sid, MethodTOTP, &fid)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"verified": true, "aal": AAL2})
}

func (h *Handler) verifyRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := httpx.Decode(w, r, &req); err != nil || req.Code == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "code is required.")
		return
	}
	uid := middleware.UserID(r.Context())
	if err := h.svc.VerifyRecoveryCode(r.Context(), uid, req.Code); err != nil {
		writeMFErr(w, err)
		return
	}
	if sid, _ := sessionOf(r); sid != uuid.Nil {
		_ = h.svc.UpgradeAssurance(r.Context(), sid, MethodRec, nil)
		_, _ = h.svc.repo.db.Pool.Exec(r.Context(),
			`UPDATE auth_sessions SET revoked_at = now(), updated_at = now() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, uid, sid)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"verified": true, "aal": AAL2, "restricted": true})
}

type stepUpInitiateRequest struct {
	OperationType   string  `json:"operation_type"`
	TargetID        string  `json:"target_id"`
	OperationDigest string  `json:"operation_digest"`
	IntentID        *string `json:"intent_id,omitempty"`
	IntentHash      string  `json:"intent_hash"`
	Purpose         string  `json:"purpose,omitempty"`
}

func (h *Handler) stepUpInitiate(w http.ResponseWriter, r *http.Request) {
	var req stepUpInitiateRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.OperationDigest == "" {
		httpx.Validation(w, map[string]string{"operation_digest": "operation_digest is required."})
		return
	}
	uid := middleware.UserID(r.Context())
	sid, tv := sessionOf(r)
	var intentID *uuid.UUID
	if req.IntentID != nil && *req.IntentID != "" {
		id, err := uuid.Parse(*req.IntentID)
		if err != nil {
			httpx.Validation(w, map[string]string{"intent_id": "intent_id must be a UUID."})
			return
		}
		intentID = &id
	}
	raw, err := h.svc.IssueChallenge(r.Context(), Binding{
		UserID: uid, SessionID: sid, TokenVersion: tv,
		Purpose: req.Purpose, OperationType: req.OperationType, TargetID: req.TargetID,
		OperationDigest: req.OperationDigest, IntentID: intentID, IntentHash: req.IntentHash,
	})
	if err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"challenge": raw, "ttl_seconds": int(ChallengeTTL.Seconds()),
	}})
}

type stepUpCompleteRequest struct {
	Challenge       string `json:"challenge"`
	OperationType   string `json:"operation_type"`
	OperationDigest string `json:"operation_digest"`
	IntentHash      string `json:"intent_hash"`
	FactorID        string `json:"factor_id"`
	Code            string `json:"code"`
}

func (h *Handler) stepUpComplete(w http.ResponseWriter, r *http.Request) {
	var req stepUpCompleteRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.Challenge == "" || req.OperationDigest == "" {
		httpx.Validation(w, map[string]string{"challenge": "challenge and operation_digest are required."})
		return
	}
	fid, err := uuid.Parse(req.FactorID)
	if err != nil || req.Code == "" {
		httpx.Validation(w, map[string]string{"code": "factor_id and code are required to complete step-up."})
		return
	}
	uid := middleware.UserID(r.Context())
	sid, tv := sessionOf(r)
	if err := h.svc.CompleteChallenge(r.Context(), CompleteRequest{
		UserID: uid, SessionID: sid, TokenVersion: tv, Raw: req.Challenge,
		OperationType: req.OperationType, OperationDigest: req.OperationDigest,
		IntentHash: req.IntentHash, FactorID: fid, Code: req.Code, Now: time.Time{},
	}); err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{"step_up": true}})
}

func (h *Handler) revokeFactor(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid factor id.")
		return
	}
	uid := middleware.UserID(r.Context())
	sid, _ := sessionOf(r)
	fresh, ferr := h.svc.AssuranceFresh(r.Context(), sid, StepUpFreshness, false)
	if ferr != nil || !fresh {
		httpx.Error(w, http.StatusForbidden, "step_up_required", "Fresh step-up authentication is required to manage factors.")
		return
	}
	priv, _ := h.svc.IsPrivileged(r.Context(), uid)
	if err := h.svc.RevokeFactor(r.Context(), uid, id, priv); err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.NoContent(w)
}

// --- WebAuthn (authenticated) ---

func (h *Handler) waRegOptions(w http.ResponseWriter, r *http.Request) {
	if h.wa == nil || !h.wa.Enabled() {
		writeMFErr(w, ErrWebAuthnDisabled)
		return
	}
	uid := middleware.UserID(r.Context())
	sid, _ := sessionOf(r)
	var sidPtr *uuid.UUID
	if sid != uuid.Nil {
		sidPtr = &sid
	}
	opts, ceremony, err := h.wa.BeginRegistration(r.Context(), uid, sidPtr)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"data":{"options":`))
	_, _ = w.Write(opts)
	_, _ = w.Write([]byte(`,"ceremony":"` + ceremony + `"}}`))
}

func (h *Handler) waRegComplete(w http.ResponseWriter, r *http.Request) {
	if h.wa == nil || !h.wa.Enabled() {
		writeMFErr(w, ErrWebAuthnDisabled)
		return
	}
	ceremony := r.URL.Query().Get("ceremony")
	if ceremony == "" {
		httpx.Validation(w, map[string]string{"ceremony": "ceremony token is required."})
		return
	}
	label := r.URL.Query().Get("label")
	if label == "" {
		label = "Passkey"
	}
	uid := middleware.UserID(r.Context())
	fid, err := h.wa.FinishRegistration(r.Context(), uid, ceremony, r, label)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"factor_id": fid.String(), "activated": true}})
}

func (h *Handler) waAuthOptions(w http.ResponseWriter, r *http.Request) {
	if h.wa == nil || !h.wa.Enabled() {
		writeMFErr(w, ErrWebAuthnDisabled)
		return
	}
	var req struct {
		Mode            string `json:"mode,omitempty"` // auth (default) | stepup
		StepupChallenge string `json:"stepup_challenge,omitempty"`
	}
	_ = httpx.Decode(w, r, &req)
	uid := middleware.UserID(r.Context())
	sid, _ := sessionOf(r)
	var sidPtr *uuid.UUID
	if sid != uuid.Nil {
		sidPtr = &sid
	}
	mode := req.Mode
	if mode == "" {
		mode = "auth"
	}
	opts, ceremony, err := h.wa.BeginLogin(r.Context(), uid, sidPtr, mode, "", req.StepupChallenge)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"data":{"options":`))
	_, _ = w.Write(opts)
	_, _ = w.Write([]byte(`,"ceremony":"` + ceremony + `"}}`))
}

func (h *Handler) waAuthComplete(w http.ResponseWriter, r *http.Request) {
	if h.wa == nil || !h.wa.Enabled() {
		writeMFErr(w, ErrWebAuthnDisabled)
		return
	}
	ceremony := r.URL.Query().Get("ceremony")
	if ceremony == "" {
		httpx.Validation(w, map[string]string{"ceremony": "ceremony token is required."})
		return
	}
	if _, _, _, err := h.wa.FinishLogin(r.Context(), ceremony, r); err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{"verified": true, "aal": AAL2}})
}

// --- Pre-auth completion (public, rate-limited group) ---

func (h *Handler) issueSession(w http.ResponseWriter, r *http.Request, userID uuid.UUID, authTime time.Time, method string, factorID *uuid.UUID) {
	if h.issuer == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "session_unavailable", "Could not establish a session.")
		return
	}
	deviceRaw := ""
	if c, cerr := r.Cookie("paysplit_device"); cerr == nil {
		deviceRaw = c.Value
	}
	sess, err := h.issuer.IssueMFASession(r.Context(), userID, authTime, method, factorID, r.UserAgent(), middleware.ClientIP(r), deviceRaw)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not establish a session.")
		return
	}
	if sess.DeviceRaw != "" {
		http.SetCookie(w, &http.Cookie{ // #nosec G124 -- device-signal cookie only (not a session credential): HttpOnly+SameSite set, Secure follows process TLS termination; trusted-proxy Secure derivation tracked as residual R-63
			Name: "paysplit_device", Value: sess.DeviceRaw, Path: "/", HttpOnly: true,
			Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600,
		})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"access_token": sess.AccessToken, "refresh_token": sess.RefreshToken,
		"token_type": "Bearer", "expires_at": sess.ExpiresAt.Format(time.RFC3339),
		"mfa_required": false,
	}})
}

func (h *Handler) loginCompleteTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		FactorID  string `json:"factor_id"`
		Code      string `json:"code"`
	}
	if err := httpx.Decode(w, r, &req); err != nil || req.Challenge == "" {
		httpx.Validation(w, map[string]string{"challenge": "challenge is required."})
		return
	}
	fid, err := uuid.Parse(req.FactorID)
	if err != nil || req.Code == "" {
		httpx.Validation(w, map[string]string{"code": "factor_id and code are required."})
		return
	}
	uid, authTime, err := h.svc.CompleteLoginTOTP(r.Context(), req.Challenge, fid, req.Code, time.Time{})
	if err != nil {
		writeMFErr(w, err)
		return
	}
	h.issueSession(w, r, uid, authTime, MethodTOTP, &fid)
}

func (h *Handler) loginCompleteRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := httpx.Decode(w, r, &req); err != nil || req.Challenge == "" || req.Code == "" {
		httpx.Validation(w, map[string]string{"challenge": "challenge and code are required."})
		return
	}
	uid, authTime, err := h.svc.CompleteLoginRecovery(r.Context(), req.Challenge, req.Code)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	h.issueSession(w, r, uid, authTime, MethodRec, nil)
}

func (h *Handler) loginEnrollBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge       string `json:"challenge"`
		Label           string `json:"label"`
		EnrollmentGrant string `json:"enrollment_grant"`
	}
	if err := httpx.Decode(w, r, &req); err != nil || req.Challenge == "" {
		httpx.Validation(w, map[string]string{"challenge": "challenge is required."})
		return
	}
	uid, purpose, err := h.svc.PreauthUser(r.Context(), req.Challenge)
	if err != nil || purpose != "login_enroll" {
		writeMFErr(w, ErrChallenge)
		return
	}
	// R-45: the login_enroll purpose exists only for privileged
	// first-factor enrollment, which additionally requires a valid
	// migrator-issued enrollment grant. Password alone is insufficient.
	valid, verr := h.svc.ValidateEnrollmentGrant(r.Context(), uid, req.EnrollmentGrant)
	if verr != nil || !valid {
		writeMFErr(w, ErrChallenge)
		return
	}
	fid, uri, err := h.svc.BeginTOTPEnrollment(r.Context(), uid, req.Label)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"factor_id": fid.String(), "otpauth_uri": uri, "status": "pending",
	}})
}

func (h *Handler) loginEnrollVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge       string `json:"challenge"`
		FactorID        string `json:"factor_id"`
		Code            string `json:"code"`
		EnrollmentGrant string `json:"enrollment_grant"`
	}
	if err := httpx.Decode(w, r, &req); err != nil || req.Challenge == "" {
		httpx.Validation(w, map[string]string{"challenge": "challenge is required."})
		return
	}
	fid, err := uuid.Parse(req.FactorID)
	if err != nil || req.Code == "" {
		httpx.Validation(w, map[string]string{"code": "factor_id and code are required."})
		return
	}
	uid, authTime, codes, err := h.svc.ActivateTOTPEnrollmentWithPreauthAndGrant(r.Context(), req.Challenge, fid, req.Code, time.Time{}, req.EnrollmentGrant)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	if h.issuer == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "session_unavailable", "Could not establish a session.")
		return
	}
	deviceRaw := ""
	if c, cerr := r.Cookie("paysplit_device"); cerr == nil {
		deviceRaw = c.Value
	}
	sess, err := h.issuer.IssueMFASession(r.Context(), uid, authTime, MethodTOTP, &fid, r.UserAgent(), middleware.ClientIP(r), deviceRaw)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not establish a session.")
		return
	}
	if sess.DeviceRaw != "" {
		http.SetCookie(w, &http.Cookie{ // #nosec G124 -- device-signal cookie only (not a session credential): HttpOnly+SameSite set, Secure follows process TLS termination; trusted-proxy Secure derivation tracked as residual R-63
			Name: "paysplit_device", Value: sess.DeviceRaw, Path: "/", HttpOnly: true,
			Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600,
		})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"access_token": sess.AccessToken, "refresh_token": sess.RefreshToken,
		"token_type": "Bearer", "expires_at": sess.ExpiresAt.Format(time.RFC3339),
		"mfa_required": false, "recovery_codes": codes,
		"note": "Recovery codes are shown only once.",
	}})
}

func (h *Handler) waPreauthOptions(w http.ResponseWriter, r *http.Request) {
	if h.wa == nil || !h.wa.Enabled() {
		writeMFErr(w, ErrWebAuthnDisabled)
		return
	}
	var req struct {
		Challenge string `json:"challenge"`
	}
	if err := httpx.Decode(w, r, &req); err != nil || req.Challenge == "" {
		httpx.Validation(w, map[string]string{"challenge": "challenge is required."})
		return
	}
	uid, purpose, err := h.svc.PreauthUser(r.Context(), req.Challenge)
	if err != nil || purpose != "login" {
		writeMFErr(w, ErrChallenge)
		return
	}
	opts, ceremony, err := h.wa.BeginLogin(r.Context(), uid, nil, "preauth", req.Challenge, "")
	if err != nil {
		writeMFErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"data":{"options":`))
	_, _ = w.Write(opts)
	_, _ = w.Write([]byte(`,"ceremony":"` + ceremony + `"}}`))
}

func (h *Handler) waPreauthComplete(w http.ResponseWriter, r *http.Request) {
	if h.wa == nil || !h.wa.Enabled() {
		writeMFErr(w, ErrWebAuthnDisabled)
		return
	}
	ceremony := r.URL.Query().Get("ceremony")
	if ceremony == "" {
		httpx.Validation(w, map[string]string{"ceremony": "ceremony token is required."})
		return
	}
	uid, fid, authTime, err := h.wa.FinishLogin(r.Context(), ceremony, r)
	if err != nil {
		writeMFErr(w, err)
		return
	}
	h.issueSession(w, r, uid, authTime, MethodWebA, &fid)
}
