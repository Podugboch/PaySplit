package payout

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

// AdminHandler exposes financial discrepancy review. It never posts ledger
// entries: compensating transactions remain an explicit, audited action.
type AdminHandler struct {
	db           *database.DB
	repo         *Repository
	approvalsSvc *approvals.Service
}

// NewAdminHandler builds the payout administration handler.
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

func NewAdminHandler(db *database.DB, repo *Repository) *AdminHandler {
	return &AdminHandler{db: db, repo: repo, approvalsSvc: approvals.NewService(db)}
}

// ReadRoutes mounts discrepancy reads (permission-gated by the router).
func (h *AdminHandler) ReadRoutes(r chi.Router) {
	r.Get("/admin/discrepancies", h.list)
}

// MutationRoutes mounts discrepancy resolution (privileged mutation).
func (h *AdminHandler) MutationRoutes(r chi.Router) {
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
		Status           string     `json:"status"`
		Resolution       string     `json:"resolution"`
		ApprovalIntentID *uuid.UUID `json:"approval_intent_id,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Invalid request body.")
		return
	}
	uid := middleware.UserID(r.Context())
	actor := uid.String()
	// Phase 14: resolution to terminal states requires consumed dual
	// approval; acknowledgement (non-terminal) stays single-actor.
	if body.Status != "acknowledged" && body.ApprovalIntentID == nil {
		httpx.Error(w, http.StatusBadRequest, "approval_required", "Resolving a discrepancy requires an approved discrepancy.resolve intent (maker-checker).")
		return
	}
	err = rbac.PrivilegedTx(r.Context(), h.db, rbac.NewRepository(), uid,
		rbac.PermDiscrepanciesResolve, "discrepancy.resolve", "financial_discrepancy", id.String(),
		middleware.RequestIDFrom(r), middleware.ClientIP(r),
		map[string]any{"status": body.Status},
		func(tx pgx.Tx) error {
			if body.ApprovalIntentID != nil {
				if err := h.approvalsSvc.ConsumeForOperationX(r.Context(), tx, *body.ApprovalIntentID, "discrepancy.resolve", id.String(), uid, sessionPtr(r)); err != nil {
					return err
				}
			}
			return h.repo.ResolveDiscrepancy(r.Context(), tx, id, body.Status, body.Resolution, actor)
		})
	if err != nil {
		if err == rbac.ErrForbidden {
			httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
			return
		}
		if err == database.ErrNotFound {
			httpx.Error(w, http.StatusNotFound, "not_found", "Discrepancy not found.")
			return
		}
		httpx.Error(w, http.StatusBadRequest, "resolve_failed", "Could not resolve discrepancy.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"resolved": true})
}
