package payout

import (
	"errors"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/wallet"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes payout endpoints.
type Handler struct {
	svc  *Service
	idem *middleware.Idempotency
}

// NewHandler builds the payout handler.
func NewHandler(svc *Service, idem *middleware.Idempotency) *Handler {
	return &Handler{svc: svc, idem: idem}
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
	p, err := h.svc.RetryPayout(r.Context(), middleware.UserID(r.Context()), id)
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
	case errors.Is(err, ErrContradictoryEvidence):
		httpx.Error(w, http.StatusConflict, "contradictory_evidence", "This payout has unresolved contradictory provider evidence and cannot be retried until it is reconciled by an administrator.")
	case errors.Is(err, wallet.ErrInsufficientWalletBalance):
		httpx.Error(w, http.StatusUnprocessableEntity, "insufficient_funds", "Insufficient collection wallet balance.")
	case errors.Is(err, kyc.ErrLimitExceeded):
		httpx.Error(w, http.StatusForbidden, "kyc_limit_exceeded", "This transfer exceeds your KYC tier limits.")
	case errors.Is(err, ErrProviderUnavailable):
		httpx.Error(w, http.StatusServiceUnavailable, "provider_unavailable", "The payment provider is not configured.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
