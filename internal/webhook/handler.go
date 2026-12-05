package webhook

import (
	"errors"
	"io"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/go-chi/chi/v5"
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
