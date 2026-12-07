package ledger

import (
	"net/http"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/go-chi/chi/v5"
)

// Handler exposes ledger operations.
type Handler struct {
	db  *database.DB
	svc *Service
}

// NewHandler builds the ledger handler.
func NewHandler(db *database.DB, svc *Service) *Handler { return &Handler{db: db, svc: svc} }

// AdminRoutes mounts admin-only ledger endpoints; callers must apply role
// authorization.
func (h *Handler) AdminRoutes(r chi.Router) {
	r.Get("/admin/ledger/reconciliation", h.reconciliation)
}

func (h *Handler) reconciliation(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.Reconcile(r.Context(), h.db.Pool)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Reconciliation failed.")
		return
	}
	status := http.StatusOK
	if !res.Balanced {
		status = http.StatusConflict
	}
	httpx.JSON(w, status, map[string]any{"data": res})
}
