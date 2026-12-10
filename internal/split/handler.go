package split

import (
	"context"
	"errors"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/recovery"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/wallet"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// ManualExecutor runs a split against an existing collection balance. It is
// implemented by the payout service to avoid a split<->payout import cycle.
type ManualExecutor interface {
	ExecuteManual(ctx context.Context, userID uuid.UUID, amountKobo int64, sel salaryid.ManualSelection) (*Execution, error)
	ExecuteManualWithRisk(ctx context.Context, userID uuid.UUID, amountKobo int64, sel salaryid.ManualSelection, sessionID *uuid.UUID, deviceRaw string, operationInstance string) (*Execution, error)
}

// Handler exposes split rule and execution endpoints.
type Handler struct {
	rules  *RuleService
	exec   *ExecutionService
	manual ManualExecutor
	idem   *middleware.Idempotency
}

// NewHandler builds the split handler.
func NewHandler(rules *RuleService, exec *ExecutionService, manual ManualExecutor, idem *middleware.Idempotency) *Handler {
	return &Handler{rules: rules, exec: exec, manual: manual, idem: idem}
}

// Routes mounts authenticated split endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/split-rules", h.listRules)
	r.Post("/split-rules", h.createRule)
	r.Patch("/split-rules/{id}", h.updateRule)
	r.Delete("/split-rules/{id}", h.deleteRule)
	r.Post("/split-rules/{id}/activate", h.setActive(true))
	r.Post("/split-rules/{id}/deactivate", h.setActive(false))
	r.Post("/splits/preview", h.preview)
	if h.idem != nil {
		r.With(h.idem.Handle).Post("/splits/execute", h.execute)
	} else {
		r.Post("/splits/execute", h.execute)
	}
	r.Get("/splits/executions", h.listExecutions)
	r.Get("/splits/executions/{id}", h.getExecution)
}

func (h *Handler) listRules(w http.ResponseWriter, r *http.Request) {
	activeOnly := r.URL.Query().Get("active") == "true"
	items, err := h.rules.List(r.Context(), middleware.UserID(r.Context()), activeOnly)
	if err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

type ruleRequest struct {
	Name          *string    `json:"name"`
	Type          *string    `json:"type"`
	AmountKobo    *int64     `json:"amount_kobo"`
	PercentageBps *int       `json:"percentage_bps"`
	BeneficiaryID *uuid.UUID `json:"beneficiary_id"`
	Priority      *int       `json:"priority"`
	IsActive      *bool      `json:"is_active"`
}

func (h *Handler) createRule(w http.ResponseWriter, r *http.Request) {
	var req ruleRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.Name == nil || req.Type == nil {
		httpx.Validation(w, map[string]string{"name": "name and type are required."})
		return
	}
	rule, err := h.rules.Create(r.Context(), middleware.UserID(r.Context()), RuleInput{
		Name: req.Name, Type: req.Type, AmountKobo: req.AmountKobo, PercentageBps: req.PercentageBps,
		BeneficiaryID: req.BeneficiaryID, Priority: req.Priority, IsActive: req.IsActive,
	})
	if err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": rule})
}

func (h *Handler) updateRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseRuleID(w, r)
	if !ok {
		return
	}
	var req ruleRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	rule, err := h.rules.Update(r.Context(), middleware.UserID(r.Context()), id, RuleInput{
		Name: req.Name, Type: req.Type, AmountKobo: req.AmountKobo, PercentageBps: req.PercentageBps,
		BeneficiaryID: req.BeneficiaryID, Priority: req.Priority, IsActive: req.IsActive,
		ClearBeneficiary: req.BeneficiaryID == nil && req.Type != nil && *req.Type == string(KindSavings),
	})
	if err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": rule})
}

func (h *Handler) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseRuleID(w, r)
	if !ok {
		return
	}
	if err := h.rules.Delete(r.Context(), middleware.UserID(r.Context()), id); err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.NoContent(w)
}

func (h *Handler) setActive(active bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRuleID(w, r)
		if !ok {
			return
		}
		rule, err := h.rules.SetActive(r.Context(), middleware.UserID(r.Context()), id, active)
		if err != nil {
			writeSplitErr(w, err)
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"data": rule})
	}
}

type amountRequest struct {
	AmountKobo int64 `json:"amount_kobo"`
}

func (h *Handler) preview(w http.ResponseWriter, r *http.Request) {
	var req amountRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.AmountKobo <= 0 {
		httpx.Validation(w, map[string]string{"amount_kobo": "Must be a positive integer amount in kobo."})
		return
	}
	res, err := h.rules.Preview(r.Context(), middleware.UserID(r.Context()), req.AmountKobo)
	if err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": res})
}

type executeRequest struct {
	AmountKobo      int64      `json:"amount_kobo"`
	SalaryDepositID *uuid.UUID `json:"salary_deposit_id"`
	PayrollSourceID *uuid.UUID `json:"payroll_source_id"`
	// RiskOperationInstance is the client-supplied durable identity of
	// the intended payment: reuse the same value when legitimately
	// re-executing a held leg after step-up/review; distinct payments
	// must supply distinct values (Phase 16 §A).
	RiskOperationInstance string `json:"risk_operation_instance"`
}

func (h *Handler) execute(w http.ResponseWriter, r *http.Request) {
	var req executeRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.AmountKobo <= 0 {
		httpx.Validation(w, map[string]string{"amount_kobo": "Must be a positive integer amount in kobo."})
		return
	}
	if h.manual == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "execution_unavailable", "Manual execution is unavailable.")
		return
	}
	var sidp *uuid.UUID
	if pr, ok := middleware.PrincipalFrom(r.Context()); ok && pr.SessionID != uuid.Nil {
		s := pr.SessionID
		sidp = &s
	}
	deviceRaw := ""
	if c, cerr := r.Cookie("paysplit_device"); cerr == nil {
		deviceRaw = c.Value
	}
	exec, err := h.manual.ExecuteManualWithRisk(r.Context(), middleware.UserID(r.Context()), req.AmountKobo,
		salaryid.ManualSelection{DepositID: req.SalaryDepositID, PayrollSourceID: req.PayrollSourceID}, sidp, deviceRaw, req.RiskOperationInstance)
	if err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"data": exec})
}

func (h *Handler) listExecutions(w http.ResponseWriter, r *http.Request) {
	limit, offset := middleware.ParsePagination(r, 20, 100)
	items, err := h.exec.List(r.Context(), middleware.UserID(r.Context()), limit, offset)
	if err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items, "limit": limit, "offset": offset})
}

func (h *Handler) getExecution(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid execution id.")
		return
	}
	exec, err := h.exec.Get(r.Context(), middleware.UserID(r.Context()), id)
	if err != nil {
		writeSplitErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": exec})
}

func parseRuleID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid split rule id.")
		return uuid.Nil, false
	}
	return id, true
}

func writeSplitErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrRuleNotFound):
		httpx.Error(w, http.StatusNotFound, "split_rule_not_found", "Split rule not found.")
	case errors.Is(err, ErrExecutionNotFound):
		httpx.Error(w, http.StatusNotFound, "split_execution_not_found", "Split execution not found.")
	case errors.Is(err, ErrBeneficiaryNotFound):
		httpx.Error(w, http.StatusUnprocessableEntity, "beneficiary_not_found", "The selected beneficiary does not exist.")
	case errors.Is(err, ErrConflictingAllocations):
		httpx.Error(w, http.StatusUnprocessableEntity, "conflicting_allocations", "Active percentage rules cannot exceed 100%.")
	case errors.Is(err, ErrInvalidRuleInput), errors.Is(err, ErrInvalidRule):
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_rule", "The split rule is invalid.")
	case errors.Is(err, ErrInvalidAmount):
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_amount", "The amount must be positive.")
	case errors.Is(err, ErrInsufficientFunds):
		httpx.Error(w, http.StatusUnprocessableEntity, "split_insufficient_funds", "Your fixed rules exceed the incoming amount.")
	case errors.Is(err, ErrRiskHoldWhole):
		httpx.Error(w, http.StatusConflict, "risk_hold", "This distribution is on hold pending verification of a payout destination. No funds were distributed.")
	case errors.Is(err, ErrRiskHeldDeposit):
		httpx.Error(w, http.StatusConflict, "risk_hold", "This distribution is restricted pending independent review. No funds were distributed.")
	case errors.Is(err, wallet.ErrInsufficientWalletBalance):
		httpx.Error(w, http.StatusUnprocessableEntity, "insufficient_funds", "Insufficient collection wallet balance.")
	case errors.Is(err, salaryid.ErrOwnership), errors.Is(err, salaryid.ErrPayrollSourceNotFound), errors.Is(err, salaryid.ErrDepositNotFound):
		httpx.Error(w, http.StatusNotFound, "not_found", "Selected resource not found.")
	case errors.Is(err, salaryid.ErrInvalidAmount):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request is not valid.")
	case errors.Is(err, salaryid.ErrInsufficientIdentified), errors.Is(err, salaryid.ErrInsufficientUnconfirmed):
		httpx.Error(w, http.StatusUnprocessableEntity, "insufficient_funds", "Insufficient funds in the selected scope.")
	case errors.Is(err, database.ErrConflict):
		httpx.Error(w, http.StatusConflict, "duplicate", "This operation was already processed.")
	case errors.Is(err, recovery.ErrQuarantined):
		httpx.Error(w, http.StatusServiceUnavailable, "recovery_quarantine", "Financial execution is suspended pending verified recovery clearance.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
