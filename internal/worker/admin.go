package worker

import (
	"net/http"
	"strconv"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// AdminHandler exposes dead-letter inspection and recovery.
type AdminHandler struct {
	db    *database.DB
	queue *Queue
}

// NewAdminHandler builds the worker administration handler.
func NewAdminHandler(db *database.DB, queue *Queue) *AdminHandler {
	return &AdminHandler{db: db, queue: queue}
}

// Routes mounts admin endpoints. It must be registered behind admin auth.
func (h *AdminHandler) Routes(r chi.Router) {
	r.Get("/admin/jobs", h.list)
	r.Post("/admin/jobs/{id}/requeue", h.requeue)
}

func (h *AdminHandler) list(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rows, err := h.db.Pool.Query(r.Context(), `SELECT id, type, attempts, max_attempts, last_error, updated_at
		FROM jobs WHERE status = 'dead' ORDER BY updated_at DESC LIMIT $1`, limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list dead jobs.")
		return
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var id uuid.UUID
		var typ string
		var attempts, max int
		var lastErr *string
		var updated any
		if err := rows.Scan(&id, &typ, &attempts, &max, &lastErr, &updated); err != nil {
			httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list dead jobs.")
			return
		}
		out = append(out, map[string]any{"id": id, "type": typ, "attempts": attempts,
			"max_attempts": max, "last_error": lastErr, "updated_at": updated})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": out})
}

func (h *AdminHandler) requeue(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid job id.")
		return
	}
	if err := h.queue.RequeueDead(r.Context(), h.db, id, "admin"); err != nil {
		if err == database.ErrNotFound {
			httpx.Error(w, http.StatusNotFound, "not_found", "Dead job not found.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not requeue job.")
		return
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"requeued": true})
}
