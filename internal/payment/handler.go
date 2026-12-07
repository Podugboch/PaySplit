package payment

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/go-chi/chi/v5"
)

// Handler exposes collection-account endpoints.
type Handler struct {
	svc   *Service
	users *user.Repository
	idem  *middleware.Idempotency
}

// NewHandler builds the payment handler.
func NewHandler(svc *Service, users *user.Repository, idem *middleware.Idempotency) *Handler {
	return &Handler{svc: svc, users: users, idem: idem}
}

// Routes mounts authenticated payment endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/payments/virtual-account", h.get)
	if h.idem != nil {
		r.With(h.idem.Handle).Post("/payments/virtual-account", h.create)
	} else {
		r.Post("/payments/virtual-account", h.create)
	}
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	a, err := h.svc.Get(r.Context(), middleware.UserID(r.Context()))
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			httpx.Error(w, http.StatusNotFound, "virtual_account_not_found", "No collection account has been created yet.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load collection account.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": a})
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	u, err := h.users.GetByID(r.Context(), h.svc.db.Pool, middleware.UserID(r.Context()))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "user_not_found", "User not found.")
		return
	}
	// Optional identity supplied transiently for providers that require a
	// BVN/NIN (Monnify reserved accounts). The number is forwarded to the
	// provider in memory only — never stored or logged by PaySplit — and
	// the body size is bounded by the global limit-body middleware.
	var identity IdentityInput
	if r.Body != nil {
		var body struct {
			IdentityType   string `json:"identity_type"`
			IdentityNumber string `json:"identity_number"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "Invalid request body.")
			return
		}
		identity = IdentityInput{Type: body.IdentityType, Number: body.IdentityNumber}
	}
	a, err := h.svc.Setup(r.Context(), u, identity)
	if err != nil {
		if errors.Is(err, ErrProviderUnavailable) {
			httpx.Error(w, http.StatusServiceUnavailable, "provider_unavailable", "Payment provider is not configured.")
			return
		}
		if errors.Is(err, ErrIdentityRequired) {
			httpx.Error(w, http.StatusBadRequest, "identity_required", "A BVN or NIN is required to create this collection account. Submit identity_type (bvn or nin) and identity_number.")
			return
		}
		if errors.Is(err, ErrOwnershipRequired) {
			httpx.Error(w, http.StatusForbidden, "ownership_evidence_required", "Ownership verification (face match with liveness) is required before creating a collection account.")
			return
		}
		if errors.Is(err, ErrIdentityMismatch) {
			httpx.Error(w, http.StatusForbidden, "identity_mismatch", "The supplied identity does not match the verified KYC identity for this account. Complete KYC verification with this identity first.")
			return
		}
		if errors.Is(err, ErrKYCRequired) {
			httpx.Error(w, http.StatusForbidden, "kyc_required", "Complete KYC verification before creating this collection account.")
			return
		}
		httpx.Error(w, http.StatusBadGateway, "provider_error", "Could not create a collection account with the provider.")
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": a})
}
