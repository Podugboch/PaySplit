package scheduler

import (
	"errors"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes schedule endpoints.
type Handler struct {
	svc *Service
}

// NewHandler builds the scheduler handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Routes mounts authenticated schedule endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/schedules", h.list)
	r.Post("/schedules", h.create)
	r.Patch("/schedules/{id}", h.update)
	r.Delete("/schedules/{id}", h.delete)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.List(r.Context(), middleware.UserID(r.Context()))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load schedules.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

type scheduleRequest struct {
	Frequency                *string    `json:"frequency"`
	DayOfMonth               *int       `json:"day_of_month"`
	AmountKobo               *int64     `json:"amount_kobo"`
	IsActive                 *bool      `json:"is_active"`
	AllowPartialDistribution *bool      `json:"allow_partial_distribution"`
	PayrollSourceID          *uuid.UUID `json:"payroll_source_id"`
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var req scheduleRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	s, err := h.svc.Create(r.Context(), middleware.UserID(r.Context()), Input(req))
	if err != nil {
		writeScheduleErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": s})
}

func (h *Handler) update(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid schedule id.")
		return
	}
	var req scheduleRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	s, err := h.svc.Update(r.Context(), middleware.UserID(r.Context()), id, Input(req))
	if err != nil {
		writeScheduleErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": s})
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid schedule id.")
		return
	}
	if err := h.svc.Delete(r.Context(), middleware.UserID(r.Context()), id); err != nil {
		writeScheduleErr(w, err)
		return
	}
	httpx.NoContent(w)
}

func writeScheduleErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "schedule_not_found", "Schedule not found.")
	case errors.Is(err, ErrInvalidSchedule):
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_schedule", "Frequency must be monthly, weekly or biweekly; monthly requires day_of_month 1-28.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
