package opsalerts

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Handler exposes admin alert endpoints (mounted behind admin auth in app).
type Handler struct {
	store *Store
}

// NewHandler builds the admin alerts handler.
func NewHandler(store *Store) *Handler { return &Handler{store: store} }

// Routes mounts /admin/alerts endpoints on an already-authenticated,
// admin-only router.
// ReadRoutes mounts alert reads (permission-gated by the router).
func (h *Handler) ReadRoutes(r chi.Router) {
	r.Get("/admin/alerts", h.list)
}

// MutationRoutes mounts alert resolution (privileged mutation).
func (h *Handler) MutationRoutes(r chi.Router) {
	r.Post("/admin/alerts/{id}/resolve", h.resolve)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	items, err := h.store.List(r.Context(), r.URL.Query().Get("status"), limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list alerts.")
		return
	}
	if items == nil {
		items = []*Alert{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

func (h *Handler) resolve(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid alert id.")
		return
	}
	actor := middleware.UserID(r.Context()).String()
	uid := middleware.UserID(r.Context())
	var ok bool
	err = rbac.PrivilegedTx(r.Context(), h.store.db(), rbac.NewRepository(), uid,
		rbac.PermAlertsResolve, "alert.resolve", "operational_alert", id.String(),
		middleware.RequestIDFrom(r), middleware.ClientIP(r), nil,
		func(tx pgx.Tx) error {
			var rerr error
			ok, rerr = h.store.ResolveTx(r.Context(), tx, id, actor)
			return rerr
		})
	if err == rbac.ErrForbidden {
		httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
		return
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, database.ErrNotFound) {
			httpx.Error(w, http.StatusNotFound, "not_found", "Alert not found.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not resolve alert.")
		return
	}
	if !ok {
		httpx.Error(w, http.StatusNotFound, "not_found", "Open alert not found.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"resolved": true})
}
