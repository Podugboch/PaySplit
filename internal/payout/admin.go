package payout

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// AdminHandler exposes financial discrepancy review. It never posts ledger
// entries: compensating transactions remain an explicit, audited action.
type AdminHandler struct {
	db   *database.DB
	repo *Repository
}

// NewAdminHandler builds the payout administration handler.
func NewAdminHandler(db *database.DB, repo *Repository) *AdminHandler {
	return &AdminHandler{db: db, repo: repo}
}

// Routes mounts admin endpoints. Register behind admin auth.
func (h *AdminHandler) Routes(r chi.Router) {
	r.Get("/admin/discrepancies", h.list)
	r.Post("/admin/discrepancies/{id}/resolve", h.resolve)
}

func (h *AdminHandler) list(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	items, err := h.repo.ListDiscrepancies(r.Context(), h.db.Pool, r.URL.Query().Get("status"), limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list discrepancies.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

func (h *AdminHandler) resolve(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid discrepancy id.")
		return
	}
	var body struct {
		Status     string `json:"status"`
		Resolution string `json:"resolution"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Invalid request body.")
		return
	}
	actor := middleware.UserID(r.Context()).String()
	if err := h.repo.ResolveDiscrepancy(r.Context(), h.db.Pool, id, body.Status, body.Resolution, actor); err != nil {
		if err == database.ErrNotFound {
			httpx.Error(w, http.StatusNotFound, "not_found", "Discrepancy not found.")
			return
		}
		httpx.Error(w, http.StatusBadRequest, "resolve_failed", "Could not resolve discrepancy.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"resolved": true})
}
