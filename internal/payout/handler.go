package payout

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/recovery"
	"github.com/Podugboch/PaySplit/internal/wallet"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes payout endpoints.
type Handler struct {
	svc          *Service
	idem         *middleware.Idempotency
	approvalsSvc *approvals.Service
}

// NewHandler builds the payout handler.
func NewHandler(svc *Service, idem *middleware.Idempotency) *Handler {
	return &Handler{svc: svc, idem: idem, approvalsSvc: approvals.NewService(svc.db)}
}

// Routes mounts authenticated payout endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/payouts", h.list)
	r.Get("/payouts/{id}", h.get)
	if h.idem != nil {
		r.With(h.idem.Handle).Post("/payouts/{id}/retry", h.retry)
	} else {
		r.Post("/payouts/{id}/retry", h.retry)
	}
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	limit, offset := middleware.ParsePagination(r, 20, 100)
	items, err := h.svc.List(r.Context(), middleware.UserID(r.Context()), limit, offset)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load payouts.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items, "limit": limit, "offset": offset})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePayoutID(w, r)
	if !ok {
		return
	}
	p, err := h.svc.Get(r.Context(), middleware.UserID(r.Context()), id)
	if err != nil {
		writePayoutErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": p})
}

func (h *Handler) retry(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePayoutID(w, r)
	if !ok {
		return
	}
	// Phase 14 acceptance: payout retry is a re-submission of money.
	// It requires a consumed payout.retry.highrisk intent — EXCEPT the
	// contradictory-evidence refusal path, which must answer 409 before
	// any approval is consumed (existing invariant, Phase 10D).
	var body struct {
		ApprovalIntentID *uuid.UUID `json:"approval_intent_id,omitempty"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)
	if body.ApprovalIntentID == nil {
		// No intent yet: run read-only refusal checks (not-found /
		// not-retryable / contradictory evidence) so refusals keep their
		// exact legacy semantics WITHOUT burning any approval, then
		// demand approval for real retries.
		if perr := h.svc.RetryBlockReason(r.Context(), middleware.UserID(r.Context()), id); perr != nil {
			writePayoutErr(w, perr)
			return
		}
		httpx.Error(w, http.StatusBadRequest, "approval_required", "Retrying a payout requires an approved payout.retry.highrisk intent (maker-checker).")
		return
	}
	var retrySID *uuid.UUID
	if pr, ok := middleware.PrincipalFrom(r.Context()); ok && pr.SessionID != uuid.Nil {
		sid := pr.SessionID
		retrySID = &sid
	}
	deviceRaw := ""
	if c, cerr := r.Cookie("paysplit_device"); cerr == nil {
		deviceRaw = c.Value
	}
	p, err := h.svc.RetryPayoutWithApprovalRisk(r.Context(), middleware.UserID(r.Context()), id, *body.ApprovalIntentID, retrySID, deviceRaw)
	if err != nil {
		writePayoutErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"data": p})
}

func parsePayoutID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid payout id.")
		return uuid.Nil, false
	}
	return id, true
}

func writePayoutErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrPayoutNotFound):
		httpx.Error(w, http.StatusNotFound, "payout_not_found", "Payout not found.")
	case errors.Is(err, ErrPayoutNotRetryable):
		httpx.Error(w, http.StatusConflict, "payout_not_retryable", "Only failed payouts can be retried.")
	case errors.Is(err, ErrOwnershipEvidenceRequired):
		httpx.Error(w, http.StatusForbidden, "ownership_evidence_required", "Ownership verification (face match with liveness) is required before payouts.")
	case errors.Is(err, ErrRiskBlocked):
		httpx.Error(w, http.StatusConflict, "risk_blocked", "This payout is blocked by a mandatory risk control.")
	case errors.Is(err, ErrRiskHold):
		httpx.Error(w, http.StatusConflict, "risk_hold", "This payout is on hold pending additional verification or review.")
	case errors.Is(err, ErrContradictoryEvidence):
		httpx.Error(w, http.StatusConflict, "contradictory_evidence", "This payout has unresolved contradictory provider evidence and cannot be retried until it is reconciled by an administrator.")
	case errors.Is(err, wallet.ErrInsufficientWalletBalance):
		httpx.Error(w, http.StatusUnprocessableEntity, "insufficient_funds", "Insufficient collection wallet balance.")
	case errors.Is(err, kyc.ErrLimitExceeded):
		httpx.Error(w, http.StatusForbidden, "kyc_limit_exceeded", "This transfer exceeds your KYC tier limits.")
	case errors.Is(err, ErrProviderUnavailable):
		httpx.Error(w, http.StatusServiceUnavailable, "provider_unavailable", "The payment provider is not configured.")
	case errors.Is(err, recovery.ErrQuarantined):
		httpx.Error(w, http.StatusServiceUnavailable, "recovery_quarantine", "Financial execution is suspended pending verified recovery clearance.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
