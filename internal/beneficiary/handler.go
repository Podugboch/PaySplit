package beneficiary

import (
	"errors"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes beneficiary endpoints.
type Handler struct {
	svc *Service
}

// NewHandler builds the beneficiary handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Routes mounts authenticated beneficiary endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/banks", h.banks)
	r.Get("/beneficiaries", h.list)
	r.Post("/beneficiaries", h.create)
	r.Post("/beneficiaries/resolve", h.resolve)
	r.Get("/beneficiaries/{id}", h.get)
	r.Patch("/beneficiaries/{id}", h.update)
	r.Delete("/beneficiaries/{id}", h.delete)
}

func (h *Handler) banks(w http.ResponseWriter, r *http.Request) {
	banks, err := h.svc.Banks(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": banks})
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	limit, offset := middleware.ParsePagination(r, 50, 200)
	items, err := h.svc.List(r.Context(), middleware.UserID(r.Context()), limit, offset)
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items, "limit": limit, "offset": offset})
}

type createRequest struct {
	Name          string `json:"name"`
	BankCode      string `json:"bank_code"`
	BankName      string `json:"bank_name"`
	AccountNumber string `json:"account_number"`
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	fields := map[string]string{}
	if req.Name == "" {
		fields["name"] = "Name is required."
	}
	if req.BankCode == "" {
		fields["bank_code"] = "Bank code is required."
	}
	if req.AccountNumber == "" {
		fields["account_number"] = "Account number is required."
	}
	if len(fields) > 0 {
		httpx.Validation(w, fields)
		return
	}
	b, err := h.svc.Create(r.Context(), middleware.UserID(r.Context()), CreateInput(req))
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": b})
}

type resolveRequest struct {
	AccountNumber string `json:"account_number"`
	BankCode      string `json:"bank_code"`
}

func (h *Handler) resolve(w http.ResponseWriter, r *http.Request) {
	var req resolveRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	resolved, err := h.svc.Resolve(r.Context(), req.AccountNumber, req.BankCode)
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": resolved})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	b, err := h.svc.Get(r.Context(), middleware.UserID(r.Context()), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": b})
}

type updateRequest struct {
	Name          *string `json:"name"`
	BankCode      *string `json:"bank_code"`
	BankName      *string `json:"bank_name"`
	AccountNumber *string `json:"account_number"`
}

func (h *Handler) update(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var req updateRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	b, err := h.svc.Update(r.Context(), middleware.UserID(r.Context()), id, UpdateInput(req))
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": b})
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), middleware.UserID(r.Context()), id); err != nil {
		writeErr(w, err)
		return
	}
	httpx.NoContent(w)
}

func parseID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid beneficiary id.")
		return uuid.Nil, false
	}
	return id, true
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "beneficiary_not_found", "Beneficiary not found.")
	case errors.Is(err, ErrDuplicate):
		httpx.Error(w, http.StatusConflict, "beneficiary_exists", "This beneficiary already exists.")
	case errors.Is(err, ErrInvalidAccount):
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_account", "The bank account could not be validated.")
	case errors.Is(err, ErrRiskBlocked):
		httpx.Error(w, http.StatusForbidden, "risk_blocked", "This change is blocked by a mandatory risk control.")
	case errors.Is(err, ErrRiskHold):
		httpx.Error(w, http.StatusConflict, "risk_hold", "This change is on hold pending verification.")
	case errors.Is(err, ErrProviderUnavailable):
		httpx.Error(w, http.StatusServiceUnavailable, "bank_provider_unavailable", "Banking services are not configured.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
