package kyc

import (
	"errors"
	"io"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes KYC endpoints.
type Handler struct {
	svc *Service
}

// NewHandler builds the KYC handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Routes mounts authenticated KYC endpoints. The original /nin, /bvn and
// /status routes are unchanged for existing clients; face-match and liveness
// session routes are additive.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/status", h.status)
	r.Post("/nin", h.submitNIN)
	r.Post("/nin/face-match", h.submitNINFaceMatch)
	r.Post("/bvn", h.submitBVN)
	r.Post("/bvn/face-match", h.submitBVNFaceMatch)
	r.Post("/liveness/sessions", h.createLivenessSession)
	r.Get("/liveness/{id}", h.getLivenessSession)
	r.Post("/liveness/{id}/simulate", h.simulateLivenessSession)
}

// WebhookRoutes mounts the provider callback (authenticated by signature).
func (h *Handler) WebhookRoutes(r chi.Router) {
	r.Post("/bytid", h.webhook)
}

func (h *Handler) submitNIN(w http.ResponseWriter, r *http.Request) {
	var req NINInput
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	v, u, err := h.svc.SubmitNINInput(r.Context(), middleware.UserID(r.Context()), req)
	if err != nil {
		writeKYCErr(w, err)
		return
	}
	writeVerificationResult(w, v, u)
}

func (h *Handler) submitNINFaceMatch(w http.ResponseWriter, r *http.Request) {
	var req NINInput
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	v, u, err := h.svc.SubmitNINFaceMatch(r.Context(), middleware.UserID(r.Context()), req)
	if err != nil {
		writeKYCErr(w, err)
		return
	}
	writeVerificationResult(w, v, u)
}

func (h *Handler) submitBVN(w http.ResponseWriter, r *http.Request) {
	var req BVNInput
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	v, u, err := h.svc.SubmitBVN(r.Context(), middleware.UserID(r.Context()), req)
	if err != nil {
		writeKYCErr(w, err)
		return
	}
	writeVerificationResult(w, v, u)
}

func (h *Handler) submitBVNFaceMatch(w http.ResponseWriter, r *http.Request) {
	var req BVNInput
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	v, u, err := h.svc.SubmitBVNFaceMatch(r.Context(), middleware.UserID(r.Context()), req)
	if err != nil {
		writeKYCErr(w, err)
		return
	}
	writeVerificationResult(w, v, u)
}

func writeVerificationResult(w http.ResponseWriter, v *Verification, u *user.User) {
	httpx.JSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{"verification": v, "kyc_status": u.KYCStatus, "kyc_tier": u.KYCTier},
	})
}

type createLivenessRequest struct {
	RedirectURL string `json:"redirect_url,omitempty"`
}

func (h *Handler) createLivenessSession(w http.ResponseWriter, r *http.Request) {
	var req createLivenessRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	resp, err := h.svc.CreateLivenessSession(r.Context(), middleware.UserID(r.Context()), req.RedirectURL)
	if err != nil {
		writeKYCErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": resp})
}

func (h *Handler) getLivenessSession(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_liveness_session", "Invalid liveness session id.")
		return
	}
	resp, err := h.svc.GetLivenessSession(r.Context(), middleware.UserID(r.Context()), id)
	if err != nil {
		writeKYCErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": resp})
}

type simulateLivenessRequest struct {
	Outcome string `json:"outcome"`
}

func (h *Handler) simulateLivenessSession(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_liveness_session", "Invalid liveness session id.")
		return
	}
	var req simulateLivenessRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	resp, err := h.svc.SimulateLivenessSession(r.Context(), middleware.UserID(r.Context()), id, req.Outcome)
	if err != nil {
		writeKYCErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": resp})
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	s, err := h.svc.Status(r.Context(), middleware.UserID(r.Context()))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load KYC status.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": s})
}

func (h *Handler) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Could not read webhook body.")
		return
	}
	sig := r.Header.Get("Bytid-Signature")
	if err := h.svc.HandleWebhook(r.Context(), body, sig); err != nil {
		switch {
		case errors.Is(err, ErrNotConfigured):
			httpx.Error(w, http.StatusServiceUnavailable, "kyc_webhook_not_configured", "KYC webhook is not configured.")
		case errors.Is(err, ErrInvalidWebhook):
			httpx.Error(w, http.StatusUnauthorized, "invalid_webhook", "Invalid webhook signature or payload.")
		default:
			httpx.Error(w, http.StatusInternalServerError, "webhook_failed", "Could not process webhook.")
		}
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"received": true})
}

func writeKYCErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidIdentifier):
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_identifier", "Enter a valid 11-digit identity number and matching details.")
	case errors.Is(err, ErrInvalidLiveness):
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_liveness_session", "The liveness session is invalid or could not be used.")
	case errors.Is(err, ErrNotConfigured):
		httpx.Error(w, http.StatusServiceUnavailable, "kyc_not_configured", "Identity verification is not available right now.")
	case errors.Is(err, ErrVerificationRejected):
		httpx.Error(w, http.StatusUnprocessableEntity, "verification_rejected", "The identity details could not be verified.")
	case errors.Is(err, ErrVerificationFailed):
		httpx.Error(w, http.StatusBadGateway, "verification_failed", "The verification provider is temporarily unavailable. Please retry.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
