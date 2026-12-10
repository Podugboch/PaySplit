package worker

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AdminHandler exposes dead-letter inspection and recovery.
type AdminHandler struct {
	db           *database.DB
	queue        *Queue
	approvalsSvc *approvals.Service
}

// NewAdminHandler builds the worker administration handler.
// SetStepUpVerifier wires Phase 15 execution evidence (app wiring).
func (h *AdminHandler) SetStepUpVerifier(v approvals.StepUpVerifier, requiredDefault bool) {
	h.approvalsSvc.SetStepUp(v)
	h.approvalsSvc.SetStepUpRequiredDefault(requiredDefault)
}

func sessionPtr(r *http.Request) *uuid.UUID {
	if pr, ok := middleware.PrincipalFrom(r.Context()); ok && pr.SessionID != uuid.Nil {
		s := pr.SessionID
		return &s
	}
	return nil
}

func NewAdminHandler(db *database.DB, queue *Queue) *AdminHandler {
	return &AdminHandler{db: db, queue: queue, approvalsSvc: approvals.NewService(db)}
}

// Routes mounts admin endpoints. It must be registered behind admin auth.
// ReadRoutes mounts read-only job administration; MutationRoutes mounts requeue.
func (h *AdminHandler) ReadRoutes(r chi.Router) {
	r.Get("/admin/jobs", h.list)
}

// MutationRoutes mounts job requeue (privileged mutation).
func (h *AdminHandler) MutationRoutes(r chi.Router) {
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
	// Phase 13 conditional-approval completion: single transaction —
	// permission revalidation, dead-job reset, job_events evidence, AND
	// chained audit commit or roll back together.
	uid := middleware.UserID(r.Context())
	// Phase 14 acceptance: requeue requires consumed job.requeue intent.
	var body struct {
		ApprovalIntentID *uuid.UUID `json:"approval_intent_id,omitempty"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)
	if body.ApprovalIntentID == nil {
		httpx.Error(w, http.StatusBadRequest, "approval_required", "Requeuing a dead job requires an approved job.requeue intent (maker-checker).")
		return
	}
	repo := rbac.NewRepository()
	intentID := *body.ApprovalIntentID
	err = rbac.PrivilegedTx(r.Context(), h.db, repo, uid,
		rbac.PermJobsRequeue, "job.requeue", "job", id.String(),
		middleware.RequestIDFrom(r), middleware.ClientIP(r), nil,
		func(tx pgx.Tx) error {
			if err := h.approvalsSvc.ConsumeForOperationX(r.Context(), tx, intentID, "job.requeue", id.String(), uid, sessionPtr(r)); err != nil {
				return err
			}
			return h.queue.RequeueDeadTx(r.Context(), tx, id, "admin:"+uid.String())
		})
	if err != nil {
		if err == rbac.ErrForbidden {
			httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
			return
		}
		if err == database.ErrNotFound {
			httpx.Error(w, http.StatusNotFound, "not_found", "Dead job not found.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not requeue job.")
		return
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"requeued": true})
}
