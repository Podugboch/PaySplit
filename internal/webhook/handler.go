package webhook

import (
	"errors"
	"io"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes provider webhook endpoints.
type Handler struct {
	svc *Service
}

// NewHandler builds the webhook handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Routes mounts public webhook endpoints (authenticated by signature).
func (h *Handler) Routes(r chi.Router) {
	r.Post("/paystack", h.paystack)
}

// AdminRoutes mounts webhook administration. Register behind admin auth.
func (h *Handler) AdminRoutes(r chi.Router) {
	r.Get("/admin/webhooks", h.list)
	r.Post("/admin/webhooks/{id}/replay", h.replay)
}

// MonnifyHandler exposes the Monnify callback endpoint.
type MonnifyHandler struct {
	svc *MonnifyService
}

// NewMonnifyHandler builds the Monnify webhook handler.
func NewMonnifyHandler(svc *MonnifyService) *MonnifyHandler { return &MonnifyHandler{svc: svc} }

// Routes mounts the Monnify webhook (authenticated by signature).
func (h *MonnifyHandler) Routes(r chi.Router) {
	r.Post("/monnify", h.webhook)
}

func (h *MonnifyHandler) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Could not read webhook body.")
		return
	}
	if err := h.svc.Handle(r.Context(), body, r.Header.Get("Monnify-Signature")); err != nil {
		if errors.Is(err, ErrInvalidSignature) {
			httpx.Error(w, http.StatusUnauthorized, "invalid_signature", "Invalid webhook signature.")
			return
		}
		if errors.Is(err, ErrInvalidPayload) {
			httpx.Error(w, http.StatusBadRequest, "invalid_payload", "Invalid webhook payload.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "webhook_failed", "Could not process webhook.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"received": true})
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	events, err := h.svc.List(r.Context(), 100)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list webhook events.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": events})
}

func (h *Handler) replay(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid webhook event id.")
		return
	}
	if err := h.svc.Replay(r.Context(), id); err != nil {
		httpx.Error(w, http.StatusConflict, "replay_rejected", err.Error())
		return
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"replayed": true})
}

func (h *Handler) paystack(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Could not read webhook body.")
		return
	}
	if err := h.svc.HandlePaystack(r.Context(), body, r.Header.Get("X-Paystack-Signature")); err != nil {
		if errors.Is(err, ErrInvalidSignature) {
			httpx.Error(w, http.StatusUnauthorized, "invalid_signature", "Invalid webhook signature.")
			return
		}
		if errors.Is(err, ErrInvalidPayload) {
			httpx.Error(w, http.StatusBadRequest, "invalid_payload", "Invalid webhook payload.")
			return
		}
		// Ask the provider to retry transient processing failures.
		httpx.Error(w, http.StatusInternalServerError, "webhook_failed", "Could not process webhook.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"received": true})
}
