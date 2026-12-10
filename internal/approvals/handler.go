package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes approval endpoints. All routes must be mounted behind
// session authentication; per-operation permissions are enforced in the
// service layer (default-deny).
type Handler struct{ svc *Service }

// NewHandler builds the approvals handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Routes mounts approval endpoints (authenticated group).
func (h *Handler) Routes(r chi.Router) {
	r.Post("/approvals/intents", h.create)
	r.Post("/approvals/intents/digest", h.digest)
	r.Get("/approvals/intents", h.list)
	r.Get("/approvals/intents/{id}", h.get)
	r.Post("/approvals/intents/{id}/approve", h.decide(true))
	r.Post("/approvals/intents/{id}/reject", h.decide(false))
	r.Post("/approvals/intents/{id}/cancel", h.cancel)
	// NOTE (Phase 14 acceptance §H): there is deliberately NO generic
	// execute endpoint. Execution happens inside the operation-specific
	// endpoints/services (suspension, routing, discrepancy, requeue,
	// replay, retry), which consume the intent atomically with the
	// business mutation. Execution status is read via GET intent.
}

type createRequest struct {
	OperationType  string          `json:"operation_type"`
	TargetType     string          `json:"target_type"`
	TargetID       string          `json:"target_id"`
	Params         json.RawMessage `json:"params,omitempty"`
	AmountKobo     *int64          `json:"amount_kobo,omitempty"`
	Currency       string          `json:"currency,omitempty"`
	DestinationRef string          `json:"destination_ref,omitempty"`
	Reason         string          `json:"reason"`
	IdempotencyKey string          `json:"idempotency_key"`
}

func writeErr(w http.ResponseWriter, err error) {
	// database.ErrNotFound surfaces from the repository layer as plain
	// "not found" (mapped in scanIntent) — normalize before switching.
	if err != nil && err.Error() == "not found" {
		err = ErrNotFound
	}
	switch {
	case errors.Is(err, rbac.ErrForbidden):
		httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
	case errors.Is(err, ErrSelfApproval):
		httpx.Error(w, http.StatusBadRequest, "self_approval", "The maker cannot approve their own intent.")
	case errors.Is(err, ErrDuplicate):
		httpx.Error(w, http.StatusConflict, "duplicate", "This intent or decision already exists.")
	case errors.Is(err, ErrExpired):
		httpx.Error(w, http.StatusGone, "expired", "This approval intent has expired.")
	case errors.Is(err, ErrInvalidState):
		httpx.Error(w, http.StatusConflict, "invalid_state", "The intent is not in a state that permits this action.")
	case errors.Is(err, ErrNotFound), errors.Is(err, database.ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "not_found", "Approval intent not found.")
	case errors.Is(err, ErrStepUpRequired):
		httpx.Error(w, http.StatusForbidden, "step_up_required", "Fresh operation-bound step-up authentication is required.")
	case errors.Is(err, ErrPolicyNotFound):
		httpx.Error(w, http.StatusBadRequest, "unknown_operation", "Unknown operation type.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not process the approval request.")
	}
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.OperationType == "" || req.IdempotencyKey == "" || len(req.Reason) < 3 {
		httpx.Validation(w, map[string]string{"operation_type": "Operation, idempotency_key and reason (>=3 chars) are required."})
		return
	}
	params := map[string]any{}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			httpx.Validation(w, map[string]string{"params": "Params must be a JSON object."})
			return
		}
	}
	uid := middleware.UserID(r.Context())
	var sid *uuid.UUID
	if p, ok := middleware.PrincipalFrom(r.Context()); ok && p.SessionID != uuid.Nil {
		s := p.SessionID
		sid = &s
	}
	it, err := h.svc.CreateIntent(r.Context(), uid, CreateInput{
		OperationType: req.OperationType, TargetType: req.TargetType, TargetID: req.TargetID,
		Params: params, AmountKobo: req.AmountKobo, Currency: req.Currency,
		DestinationRef: req.DestinationRef, Reason: req.Reason, IdempotencyKey: req.IdempotencyKey,
		SessionID: sid,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": it})
}

// digest returns the canonical intent hash for a proposed operation
// so the maker can complete operation-bound step-up BEFORE creating
// the intent (Phase 15). Requires the maker permission for the
// operation; the hash binds maker identity, so it is caller-specific.
func (h *Handler) digest(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.OperationType == "" {
		httpx.Validation(w, map[string]string{"operation_type": "Operation is required."})
		return
	}
	uid := middleware.UserID(r.Context())
	pol, err := h.svc.PolicyFor(r.Context(), h.svc.db.Pool, req.OperationType)
	if err != nil {
		writeErr(w, err)
		return
	}
	set, err := h.svc.rbac.PermissionsFor(r.Context(), h.svc.db.Pool, uid)
	if err != nil || !set[pol.MakerPermission] {
		httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
		return
	}
	params := map[string]any{}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			httpx.Validation(w, map[string]string{"params": "Params must be a JSON object."})
			return
		}
	}
	paramsJSON, _ := json.Marshal(params)
	hash := CanonicalHash(req.OperationType, pol.PolicyVersion, uid, req.TargetType, req.TargetID, req.DestinationRef, req.AmountKobo, paramsJSON)
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{"operation_digest": hash, "policy_version": pol.PolicyVersion}})
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	uid := middleware.UserID(r.Context())
	items, err := h.svc.ListForChecker(r.Context(), uid, limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list approval requests.")
		return
	}
	if items == nil {
		items = []Intent{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid intent id.")
		return
	}
	uid := middleware.UserID(r.Context())
	it, err := h.svc.GetIntent(r.Context(), h.svc.db.Pool, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	// Visibility: maker, any checker-decision holder for the operation,
	// or auditors/security admins. Others get 404-equivalent denial.
	if it.MakerID != uid {
		set, serr := h.svc.rbac.PermissionsFor(r.Context(), h.svc.db.Pool, uid)
		if serr != nil || !(set[rbac.PermAuditRead] || set[rbac.PermRolesAssign]) {
			pol, perr := h.svc.PolicyFor(r.Context(), h.svc.db.Pool, it.OperationType)
			if perr != nil || !set[pol.CheckerPermission] {
				httpx.Error(w, http.StatusNotFound, "not_found", "Approval intent not found.")
				return
			}
		}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": it})
}

type decideRequest struct {
	Reason string `json:"reason"`
}

func (h *Handler) decide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(chi.URLParam(r, "id"))
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid intent id.")
			return
		}
		var req decideRequest
		if err := httpx.Decode(w, r, &req); err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
			return
		}
		uid := middleware.UserID(r.Context())
		var sid *uuid.UUID
		if p, ok := middleware.PrincipalFrom(r.Context()); ok && p.SessionID != uuid.Nil {
			s := p.SessionID
			sid = &s
		}
		if err := h.svc.Decide(r.Context(), uid, id, approve, req.Reason, sid, middleware.RequestIDFrom(r), middleware.ClientIP(r)); err != nil {
			writeErr(w, err)
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"decided": true})
	}
}

func (h *Handler) cancel(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid intent id.")
		return
	}
	uid := middleware.UserID(r.Context())
	if err := h.svc.Cancel(r.Context(), uid, id); err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"cancelled": true})
}

// (Generic execute endpoint removed in the Phase 14 acceptance review:
// execution is operation-specific; see Routes note.)

var _ = context.Background
