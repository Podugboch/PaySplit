package risk

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// CookieName is the server-issued device cookie.
const CookieName = "paysplit_device"

// Handler exposes risk/device endpoints. Owner routes mount plain;
// review/policy routes are mounted by app behind permission middleware.
type Handler struct {
	svc *Service
	db  *database.DB
}

// NewHandler builds the handler.
func NewHandler(svc *Service, db *database.DB) *Handler { return &Handler{svc: svc, db: db} }

// Routes mounts owner-scoped assessment + device endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/risk/assessments", h.listAssessments)
	r.Get("/risk/assessments/{id}", h.getAssessment)
	r.Get("/devices", h.listDevices)
	r.Post("/devices", h.enrollDevice)
	r.Delete("/devices/{id}", h.revokeDevice)
}

// ReviewRoutes mounts the review queue + decisions (risk:review perm
// middleware applied by the caller; the service re-checks in-tx).
func (h *Handler) ReviewRoutes(r chi.Router) {
	r.Get("/risk/review-queue", h.reviewQueue)
	r.Post("/risk/assessments/{id}/review", h.review)
}

// PolicyReadRoutes mounts policy inspection (risk:policy:read).
func (h *Handler) PolicyReadRoutes(r chi.Router) {
	r.Get("/admin/risk/policies", h.listPolicies)
	r.Get("/admin/risk/parity", h.parity)
}

func (h *Handler) parity(w http.ResponseWriter, r *http.Request) {
	rep, err := h.svc.Parity(r.Context(), h.db.Pool)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Parity report unavailable.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": rep})
}

// PolicyWriteRoutes mounts policy draft creation (risk:policy:propose)
// and approval-gated activation (risk:policy:decide).
func (h *Handler) PolicyWriteRoutes(r chi.Router) {
	r.Post("/admin/risk/policies", h.createPolicy)
	r.Post("/admin/risk/policies/{id}/activate", h.activatePolicy)
}

// CreatePolicyRoutes mounts only draft creation (propose permission).
func (h *Handler) CreatePolicyRoutes(r chi.Router) {
	r.Post("/admin/risk/policies", h.createPolicy)
}

// ActivatePolicyRoutes mounts only activation (decide permission;
// maker-checker intent consumed inside the service).
func (h *Handler) ActivatePolicyRoutes(r chi.Router) {
	r.Post("/admin/risk/policies/{id}/activate", h.activatePolicy)
}

// TouchMiddleware records device last-seen for recognized devices on
// authenticated requests (best-effort; never blocks the request).
func (s *Service) TouchMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
			if pr, ok := middleware.PrincipalFrom(r.Context()); ok {
				sid := pr.SessionID
				var sidp *uuid.UUID
				if sid != uuid.Nil {
					sidp = &sid
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				s.TouchDeviceByRaw(ctx, pr.UserID, c.Value, sidp)
				cancel()
			}
		}
	})
}

func (h *Handler) listAssessments(w http.ResponseWriter, r *http.Request) {
	limit, _ := middleware.ParsePagination(r, 50, 200)
	items, err := h.svc.ListAssessmentsForUser(r.Context(), h.db.Pool, middleware.UserID(r.Context()), limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load assessments.")
		return
	}
	// Step-up digests are owner-only conveniences; list view omits them.
	for i := range items {
		items[i].StepUpDigest = ""
		items[i].SignalSnapshot = nil
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

func (h *Handler) getAssessment(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid assessment id.")
		return
	}
	a, err := h.svc.GetAssessment(r.Context(), h.db.Pool, id)
	if err != nil || a == nil {
		httpx.Error(w, http.StatusNotFound, "assessment_not_found", "Assessment not found.")
		return
	}
	caller := middleware.UserID(r.Context())
	isOwner := a.UserID == caller
	if !isOwner {
		// Reviewers may read; everyone else gets a generic 404 (no
		// cross-user enumeration).
		set, perr := rbac.NewRepository().PermissionsFor(r.Context(), h.db.Pool, caller)
		if perr != nil || !rbac.Has(set, rbac.PermRiskReview) {
			httpx.Error(w, http.StatusNotFound, "assessment_not_found", "Assessment not found.")
			return
		}
		a.StepUpDigest = ""
	}
	if a.SignalSnapshot != nil {
		// Never expose raw signal values beyond categories the owner
		// already knows; keep the snapshot minimal in API responses.
		a.SignalSnapshot = map[string]any{
			"device_state": a.SignalSnapshot["device_state"],
		}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": a})
}

func (h *Handler) reviewQueue(w http.ResponseWriter, r *http.Request) {
	limit, _ := middleware.ParsePagination(r, 50, 200)
	items, err := h.svc.ReviewQueue(r.Context(), h.db.Pool, limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load review queue.")
		return
	}
	for i := range items {
		items[i].StepUpDigest = ""
		items[i].SignalSnapshot = nil
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

type reviewRequest struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func (h *Handler) review(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid assessment id.")
		return
	}
	var req reviewRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.Decision != "approved" && req.Decision != "rejected" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Decision must be approved or rejected.")
		return
	}
	caller := middleware.UserID(r.Context())
	var sidp *uuid.UUID
	if pr, ok := middleware.PrincipalFrom(r.Context()); ok && pr.SessionID != uuid.Nil {
		s := pr.SessionID
		sidp = &s
	}
	if err := h.svc.ReviewDecision(r.Context(), caller, sidp, id, req.Decision, req.Reason); err != nil {
		switch {
		case errors.Is(err, ErrAssessmentNotFound):
			httpx.Error(w, http.StatusNotFound, "assessment_not_found", "Assessment not found.")
		case errors.Is(err, ErrSelfReview):
			httpx.Error(w, http.StatusForbidden, "risk_self_review", "You cannot review your own operation.")
		case errors.Is(err, ErrHardProhibition):
			httpx.Error(w, http.StatusConflict, "risk_hard_prohibition", "A hard prohibition cannot be cleared by review.")
		case errors.Is(err, ErrAssessmentExpired):
			httpx.Error(w, http.StatusConflict, "risk_assessment_expired", "This assessment has expired; reassess the operation.")
		case errors.Is(err, ErrReviewAlreadyDecided):
			httpx.Error(w, http.StatusConflict, "risk_review_decided", "You have already decided this assessment.")
		case errors.Is(err, rbac.ErrForbidden):
			httpx.Error(w, http.StatusForbidden, "forbidden", "Forbidden.")
		default:
			httpx.Error(w, http.StatusInternalServerError, "internal_error", "Review could not be recorded.")
		}
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": id, "decision": req.Decision, "review_status": req.Decision}})
}

func (h *Handler) listDevices(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListDevices(r.Context(), h.db.Pool, middleware.UserID(r.Context()))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load devices.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

type enrollRequest struct {
	Label string `json:"label"`
}

func (h *Handler) enrollDevice(w http.ResponseWriter, r *http.Request) {
	var req enrollRequest
	_ = httpx.Decode(w, r, &req)
	caller := middleware.UserID(r.Context())
	var sidp *uuid.UUID
	if pr, ok := middleware.PrincipalFrom(r.Context()); ok && pr.SessionID != uuid.Nil {
		s := pr.SessionID
		sidp = &s
	}
	raw, id, err := h.svc.EnrollDevice(r.Context(), caller, sidp, req.Label)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Device could not be enrolled.")
		return
	}
	secure := r.TLS != nil
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- device-signal cookie only (not a session credential): HttpOnly+SameSite set, Secure follows process TLS termination; trusted-proxy Secure derivation tracked as residual R-63
		Name: CookieName, Value: raw, Path: "/", HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600,
	})
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"id": id, "label": req.Label}})
}

func (h *Handler) revokeDevice(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid device id.")
		return
	}
	if err := h.svc.RevokeDevice(r.Context(), middleware.UserID(r.Context()), id); err != nil {
		if errors.Is(err, ErrDeviceNotFound) {
			httpx.Error(w, http.StatusNotFound, "device_not_found", "Device not found.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Device could not be revoked.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": id, "revoked": true}})
}

func (h *Handler) listPolicies(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListPolicies(r.Context(), h.db.Pool)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load policies.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

type createPolicyRequest struct {
	Name  string `json:"name"`
	Mode  string `json:"mode"`
	Rules []Rule `json:"rules"`
}

func (h *Handler) createPolicy(w http.ResponseWriter, r *http.Request) {
	var req createPolicyRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.Name == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	id, version, err := h.svc.CreatePolicyDraft(r.Context(), middleware.UserID(r.Context()), req.Name, req.Mode, req.Rules)
	if err != nil {
		if errors.Is(err, ErrInvalidPolicy) {
			httpx.Error(w, http.StatusBadRequest, "invalid_policy", "Policy is invalid.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Policy could not be created.")
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"id": id, "version": version}})
}

type activateRequest struct {
	ApprovalIntentID uuid.UUID `json:"approval_intent_id"`
}

func (h *Handler) activatePolicy(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid policy id.")
		return
	}
	var req activateRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.ApprovalIntentID == uuid.Nil {
		httpx.Error(w, http.StatusBadRequest, "approval_required", "Activation requires an approved risk.policy.activate intent.")
		return
	}
	caller := middleware.UserID(r.Context())
	var sidp *uuid.UUID
	if pr, ok := middleware.PrincipalFrom(r.Context()); ok && pr.SessionID != uuid.Nil {
		s := pr.SessionID
		sidp = &s
	}
	if err := h.svc.ActivatePolicy(r.Context(), id, req.ApprovalIntentID, caller, sidp); err != nil {
		httpx.Error(w, http.StatusForbidden, "policy_activation_refused", "Policy activation was refused.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": id, "active": true}})
}
