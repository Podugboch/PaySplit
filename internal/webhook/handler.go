package webhook

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Handler exposes provider webhook endpoints.
type Handler struct {
	svc          *Service
	approvalsSvc *approvals.Service
}

// NewHandler builds the webhook handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc, approvalsSvc: approvals.NewService(svc.db)}
}

// SetStepUpVerifier wires Phase 15 execution evidence (app wiring).
func (h *Handler) SetStepUpVerifier(v approvals.StepUpVerifier, requiredDefault bool) {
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

// Routes mounts public webhook endpoints (authenticated by signature).
func (h *Handler) Routes(r chi.Router) {
	r.Post("/paystack", h.paystack)
}

// AdminReadRoutes mounts webhook reads (permission-gated by the router).
func (h *Handler) AdminReadRoutes(r chi.Router) {
	r.Get("/admin/webhooks", h.list)
}

// AdminMutationRoutes mounts webhook replay (privileged mutation).
func (h *Handler) AdminMutationRoutes(r chi.Router) {
	r.Post("/admin/webhooks/{id}/replay", h.replay)
}

// MonnifyHandler exposes the Monnify callback endpoint.
type MonnifyHandler struct {
	svc *MonnifyService
}

// NewMonnifyHandler builds the Monnify webhook handler.
func NewMonnifyHandler(svc *MonnifyService) *MonnifyHandler { return &MonnifyHandler{svc: svc} }

// Routes mounts the Monnify webhook (authenticated by signature).
func (h *MonnifyHandler) Routes(r chi.Router) {
	r.Post("/monnify", h.webhook)
}

func (h *MonnifyHandler) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Could not read webhook body.")
		return
	}
	if err := h.svc.Handle(r.Context(), body, r.Header.Get("Monnify-Signature")); err != nil {
		if errors.Is(err, ErrInvalidSignature) {
			httpx.Error(w, http.StatusUnauthorized, "invalid_signature", "Invalid webhook signature.")
			return
		}
		if errors.Is(err, ErrInvalidPayload) {
			httpx.Error(w, http.StatusBadRequest, "invalid_payload", "Invalid webhook payload.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "webhook_failed", "Could not process webhook.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"received": true})
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	events, err := h.svc.List(r.Context(), 100)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list webhook events.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": events})
}

func (h *Handler) replay(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid webhook event id.")
		return
	}
	uid := middleware.UserID(r.Context())
	// Phase 14 acceptance: replay requires consumed webhook.replay intent.
	var body struct {
		ApprovalIntentID *uuid.UUID `json:"approval_intent_id,omitempty"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)
	if body.ApprovalIntentID == nil {
		httpx.Error(w, http.StatusBadRequest, "approval_required", "Replaying a webhook requires an approved webhook.replay intent (maker-checker).")
		return
	}
	intentID := *body.ApprovalIntentID
	if err := rbac.PrivilegedTx(r.Context(), h.svc.db, rbac.NewRepository(), uid,
		rbac.PermWebhooksReplay, "webhook.replay", "webhook_event", id.String(),
		middleware.RequestIDFrom(r), middleware.ClientIP(r), nil,
		func(tx pgx.Tx) error {
			if err := h.approvalsSvc.ConsumeForOperationX(r.Context(), tx, intentID, "webhook.replay", id.String(), uid, sessionPtr(r)); err != nil {
				return err
			}
			return h.svc.ReplayTx(r.Context(), tx, id)
		}); err != nil {
		if err == rbac.ErrForbidden {
			httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
			return
		}
		httpx.Error(w, http.StatusConflict, "replay_rejected", err.Error())
		return
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"replayed": true})
}

func (h *Handler) paystack(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Could not read webhook body.")
		return
	}
	if err := h.svc.HandlePaystack(r.Context(), body, r.Header.Clone()); err != nil {
		if errors.Is(err, ErrInvalidSignature) {
			httpx.Error(w, http.StatusUnauthorized, "invalid_signature", "Invalid webhook signature.")
			return
		}
		if errors.Is(err, ErrInvalidPayload) {
			httpx.Error(w, http.StatusBadRequest, "invalid_payload", "Invalid webhook payload.")
			return
		}
		// Ask the provider to retry transient processing failures.
		httpx.Error(w, http.StatusInternalServerError, "webhook_failed", "Could not process webhook.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"received": true})
}
