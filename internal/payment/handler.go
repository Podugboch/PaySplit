package payment

import (
	"errors"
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
	a, err := h.svc.Setup(r.Context(), u)
	if err != nil {
		if errors.Is(err, ErrProviderUnavailable) {
			httpx.Error(w, http.StatusServiceUnavailable, "provider_unavailable", "Payment provider is not configured.")
			return
		}
		httpx.Error(w, http.StatusBadGateway, "provider_error", "Could not create a collection account with the provider.")
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": a})
}
