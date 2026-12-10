package salaryid

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/money"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Enqueuer persists background jobs (implemented by worker.Queue).
type Enqueuer interface {
	Enqueue(ctx context.Context, q database.Querier, jobType string, payload any, runAt time.Time) error
}

// notifier is the minimal notification surface the handler needs
// (implemented by notification.Service; an interface avoids an import
// cycle through split).
type notifier interface {
	NotifyDeduped(ctx context.Context, q database.Querier, userID *uuid.UUID, typ, recipient, subject, body, dedupeKey string) (uuid.UUID, bool, error)
}

// Handler exposes payroll-source management and deposit confirmation.
// All routes are owner-scoped; foreign records read as 404.
type Handler struct {
	svc           *Service
	db            *database.DB
	queue         Enqueuer
	notifications notifier
	rbacRepo      *rbac.Repository
	approvals     *approvals.Service
}

// NewHandler builds the salary-identification HTTP handler. queue may be
// nil (confirmation then enqueues no re-drive trigger — the deposit
// remains eligible for the next process job / scheduler run).
// SetStepUpVerifier wires Phase 15 execution evidence (app wiring).
func (h *Handler) SetStepUpVerifier(v approvals.StepUpVerifier, requiredDefault bool) {
	h.approvals.SetStepUp(v)
	h.approvals.SetStepUpRequiredDefault(requiredDefault)
}

func NewHandler(svc *Service, db *database.DB, queue Enqueuer, notifications notifier) *Handler {
	return &Handler{svc: svc, db: db, queue: queue, notifications: notifications, rbacRepo: rbac.NewRepository(), approvals: approvals.NewService(db)}
}

// Routes mounts salary-identification endpoints (authenticated group).
func (h *Handler) Routes(r chi.Router) {
	r.Get("/payroll-sources", h.listSources)
	r.Post("/payroll-sources", h.createSource)
	r.Patch("/payroll-sources/{id}", h.updateSource)
	r.Delete("/payroll-sources/{id}", h.deleteSource)
	r.Get("/salary-deposits", h.listDeposits)
	r.Get("/salary-deposits/{id}", h.getDeposit)
	r.Post("/salary-deposits/{id}/confirm-salary", h.confirmSalary)
	r.Post("/salary-deposits/{id}/confirm-non-salary", h.confirmNonSalary)
}

func salaryErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDepositNotFound), errors.Is(err, ErrPayrollSourceNotFound), errors.Is(err, ErrOwnership):
		httpx.Error(w, http.StatusNotFound, "not_found", "Resource not found.")
	case errors.Is(err, ErrTierInsufficient):
		httpx.Error(w, http.StatusForbidden, "kyc_tier_insufficient", "Ownership verification (Tier 2+) is required.")
	case errors.Is(err, ErrInvalidTransition):
		httpx.Error(w, http.StatusConflict, "invalid_transition", "This deposit cannot be confirmed in its current state.")
	case errors.Is(err, ErrInsufficientEvidence):
		httpx.Error(w, http.StatusUnprocessableEntity, "insufficient_evidence", "Sender evidence is required to create a payroll source for this deposit.")
	case errors.Is(err, ErrNothingToAllocate), errors.Is(err, ErrInsufficientUnconfirmed):
		httpx.Error(w, http.StatusUnprocessableEntity, "nothing_to_allocate", "No unconsumed, available funds remain on this deposit to confirm.")
	case errors.Is(err, ErrInvalidAmount):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request is not valid.")
	case errors.Is(err, ErrConflict):
		httpx.Error(w, http.StatusConflict, "conflict", "Conflicting record already exists.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Request failed.")
	}
}

func parseID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid id.")
		return uuid.Nil, false
	}
	return id, true
}

type createSourceRequest struct {
	Provider            string `json:"provider"`
	SenderAccountNumber string `json:"sender_account_number"` // write-only: fingerprinted, never stored or echoed
	SenderBank          string `json:"sender_bank"`
	DisplayName         string `json:"display_name"`
	NarrationPattern    string `json:"narration_pattern"`
	AmountMinKobo       *int64 `json:"amount_min_kobo"`
	AmountMaxKobo       *int64 `json:"amount_max_kobo"`
}

func (h *Handler) createSource(w http.ResponseWriter, r *http.Request) {
	var req createSourceRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.SenderAccountNumber == "" {
		httpx.Validation(w, map[string]string{"sender_account_number": "Required; it is fingerprinted and never stored."})
		return
	}
	fp := h.svc.senderKeys.FingerprintCurrent(req.Provider, req.SenderBank, req.SenderAccountNumber)
	if fp == "" {
		httpx.Validation(w, map[string]string{"sender_account_number": "Must contain digits."})
		return
	}
	src := &PayrollSource{UserID: middleware.UserID(r.Context()), Provider: req.Provider,
		Fingerprint: fp, Fingerprints: h.svc.senderKeys.AllFingerprints(req.Provider, req.SenderBank, req.SenderAccountNumber),
		SenderBank: req.SenderBank, DisplayName: req.DisplayName,
		NarrationPattern: req.NarrationPattern, AmountMinKobo: req.AmountMinKobo, AmountMaxKobo: req.AmountMaxKobo}
	err := h.db.WithTx(r.Context(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return h.svc.CreatePayrollSource(r.Context(), tx, src)
	})
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": src})
}

func (h *Handler) listSources(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListPayrollSources(r.Context(), h.db.Pool, middleware.UserID(r.Context()))
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

type updateSourceRequest struct {
	DisplayName      *string `json:"display_name"`
	NarrationPattern *string `json:"narration_pattern"`
	SenderBank       *string `json:"sender_bank"`
	AmountMinKobo    *int64  `json:"amount_min_kobo"`
	AmountMaxKobo    *int64  `json:"amount_max_kobo"`
	IsActive         *bool   `json:"is_active"`
}

func (h *Handler) updateSource(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var req updateSourceRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	var out *PayrollSource
	err := h.db.WithTx(r.Context(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		out, err = h.svc.UpdatePayrollSource(r.Context(), tx, middleware.UserID(r.Context()), id, UpdatePayrollSourceInput(req))
		return err
	})
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": out})
}

func (h *Handler) deleteSource(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	userID := middleware.UserID(r.Context())
	err := h.db.WithTx(r.Context(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return h.svc.DeactivatePayrollSource(r.Context(), tx, userID, id)
	})
	if err != nil {
		salaryErr(w, err)
		return
	}
	src, err := h.svc.GetPayrollSource(r.Context(), h.db.Pool, userID, id)
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": src})
}

func (h *Handler) listDeposits(w http.ResponseWriter, r *http.Request) {
	limit, offset := middleware.ParsePagination(r, 20, 100)
	items, err := h.svc.ListDeposits(r.Context(), h.db.Pool, middleware.UserID(r.Context()),
		r.URL.Query().Get("classification_status"), limit, offset)
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items, "limit": limit, "offset": offset})
}

func (h *Handler) getDeposit(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	v, err := h.svc.GetDeposit(r.Context(), h.db.Pool, middleware.UserID(r.Context()), id)
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": v})
}

type confirmSalaryRequest struct {
	CreatePayrollSource bool   `json:"create_payroll_source"`
	DisplayName         string `json:"display_name"`
	NarrationPattern    string `json:"narration_pattern"`
	SenderBank          string `json:"sender_bank"`
}

func (h *Handler) confirmSalary(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var req confirmSalaryRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	userID := middleware.UserID(r.Context())
	deficitBefore := int64(0)
	if balBefore, berr := h.svc.GetBalances(r.Context(), h.db.Pool, userID); berr == nil {
		deficitBefore = balBefore.Deficit
	}
	err := h.db.WithTx(r.Context(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := h.svc.ConfirmSalary(r.Context(), tx, userID, id, ConfirmOptions(req)); err != nil {
			return err
		}
		// Durable deduplicated confirmation notification (Phase 10C.5).
		if h.notifications != nil {
			var email, first string
			var amount int64
			var ref string
			if err := tx.QueryRow(r.Context(), `SELECT u.email, u.first_name, d.amount_kobo, d.provider_reference
				FROM users u JOIN salary_deposits d ON d.user_id = u.id
				WHERE u.id = $1 AND d.id = $2`, userID, id).Scan(&email, &first, &amount, &ref); err == nil {
				body := fmt.Sprintf("Hello %s,\n\nYour deposit of %s (%s) has been confirmed as salary and will be distributed by your split rules.", first, money.Kobo(amount), ref)
				if _, _, err := h.notifications.NotifyDeduped(r.Context(), tx, &userID, "salary_confirmed", email, "Salary confirmed", body, "confirmed:"+id.String()); err != nil {
					return err
				}
			}
		}
		// Re-drive distribution atomically with confirmation: the
		// deposit-processing job now finds the deposit eligible and
		// distributes exactly once (execution-exists guard inside).
		if h.queue != nil {
			return h.queue.Enqueue(r.Context(), tx, JobProcessSalaryDepositTrigger,
				map[string]any{"deposit_id": id}, time.Now())
		}
		return nil
	})
	if err != nil {
		salaryErr(w, err)
		return
	}
	// Deficit-recovery notice when this confirmation covered part/all of
	// a reversal deficit (Phase 10C.5 §8; deduped per deposit).
	if h.notifications != nil && deficitBefore > 0 {
		if balAfter, berr := h.svc.GetBalances(r.Context(), h.db.Pool, userID); berr == nil && balAfter.Deficit < deficitBefore {
			var email, first string
			if err := h.db.Pool.QueryRow(r.Context(), `SELECT email, first_name FROM users WHERE id = $1`, userID).Scan(&email, &first); err == nil {
				body := fmt.Sprintf("Hello %s,\n\nYour confirmed salary deposit reduced your outstanding reversal deficit from %s to %s. Automatic distributions remain suspended while any deficit remains.", first, money.Kobo(deficitBefore), money.Kobo(balAfter.Deficit))
				_, _, _ = h.notifications.NotifyDeduped(r.Context(), h.db.Pool, &userID, "deficit_recovered", email, "Reversal deficit recovery", body, "deficit_recovered:"+id.String())
			}
		}
	}
	v, err := h.svc.GetDeposit(r.Context(), h.db.Pool, userID, id)
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": v})
}

func (h *Handler) confirmNonSalary(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	userID := middleware.UserID(r.Context())
	err := h.db.WithTx(r.Context(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return h.svc.ConfirmNonSalary(r.Context(), tx, userID, id)
	})
	if err != nil {
		salaryErr(w, err)
		return
	}
	v, err := h.svc.GetDeposit(r.Context(), h.db.Pool, userID, id)
	if err != nil {
		salaryErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": v})
}

// AdminRoutes mounts admin-only salary-identification operational views.
// AdminReadRoutes mounts salary-identification status reads.
func (h *Handler) AdminReadRoutes(r chi.Router) {
	r.Get("/admin/salary-identification/status", h.adminStatus)
}

// SuspendRoutes mounts the suspension toggle. Direction-specific
// authorization (salary:suspend vs salary:resume) is enforced in-tx by
// setSuspended below; the router mount carries no permission middleware
// for this path because both directions share it.
func (h *Handler) SuspendRoutes(r chi.Router) {
	r.Put("/admin/salary-identification/suspension", h.setSuspendedDirection())
}

// ResumeRoutes is intentionally empty: resume travels the same path and
// is authorized in-tx (see SuspendRoutes note).
func (h *Handler) ResumeRoutes(r chi.Router) {}

func (h *Handler) setSuspendedDirection() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req suspensionRequest
		if err := httpx.Decode(w, r, &req); err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
			return
		}
		want := req.Suspended
		uid := middleware.UserID(r.Context())
		perm := rbac.PermSalarySuspend
		if !want {
			perm = rbac.PermSalaryResume
		}
		if !want && req.ApprovalIntentID == nil {
			httpx.Error(w, http.StatusBadRequest, "approval_required", "Resuming distribution requires an approved salary.resume intent (maker-checker).")
			return
		}
		err := h.db.WithTx(r.Context(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := h.rbacRepo.CheckInTx(r.Context(), tx, uid, perm); err != nil {
				return err
			}
			if !want {
				var execSID *uuid.UUID
				if pr, ok := middleware.PrincipalFrom(r.Context()); ok && pr.SessionID != uuid.Nil {
					sid := pr.SessionID
					execSID = &sid
				}
				// Consume the approval atomically inside the same tx.
				// Generation binding (§M): the intent must have been
				// approved against the CURRENT suspension generation —
				// a newer emergency suspension invalidates older approvals.
				gen, gerr := h.svc.SuspensionGeneration(r.Context(), tx)
				if gerr != nil {
					return gerr
				}
				if err := h.approvals.ConsumeForResumeX(r.Context(), tx, *req.ApprovalIntentID, uid, gen, execSID); err != nil {
					return err
				}
			}
			actor := "admin:" + uid.String()
			if err := h.svc.SetAutoDistributionSuspended(r.Context(), tx, req.Suspended, actor, req.Reason); err != nil {
				return err
			}
			var sid *uuid.UUID
			if p, ok := middleware.PrincipalFrom(r.Context()); ok && p.SessionID != uuid.Nil {
				sid = &p.SessionID
			}
			return rbac.AppendAudit(r.Context(), tx, rbac.AuditEvent{
				ActorID: &uid, ActorType: "admin", SessionID: sid, Permission: perm,
				Action: "salary.suspension.set", TargetType: "salary_suspension", TargetID: "global",
				Outcome: rbac.AuditSuccess, ReasonCode: "operator", RequestID: middleware.RequestIDFrom(r),
				IP:       middleware.ClientIP(r),
				Metadata: map[string]any{"permission": perm, "new_status": req.Suspended, "reason": req.Reason},
			})
		})
		if err != nil {
			if errors.Is(err, rbac.ErrForbidden) {
				httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
				return
			}
			if errors.Is(err, approvals.ErrInvalidState) || errors.Is(err, approvals.ErrExpired) || errors.Is(err, approvals.ErrDuplicate) {
				httpx.Error(w, http.StatusConflict, "approval_invalid", "The approval intent is not valid for this operation.")
				return
			}
			salaryErr(w, err)
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"suspended": req.Suspended, "reason": req.Reason, "updated_by": "admin:" + uid.String(),
		}})
	}
}

type suspensionRequest struct {
	Suspended bool   `json:"suspended"`
	Reason    string `json:"reason"`
	// ApprovalIntentID is required to RESUME (Phase 14 dual): an APPROVED
	// salary.resume intent created by a different maker. Resuming without
	// one fails closed; suspending needs none (asymmetric emergency).
	ApprovalIntentID *uuid.UUID `json:"approval_intent_id,omitempty"`
}

// setSuspension delegates to the direction-aware handler.
func (h *Handler) setSuspension(w http.ResponseWriter, r *http.Request) {
	h.setSuspendedDirection()(w, r)
}

// adminStatus returns the activation-reconciliation report (read-only).
// Deposit references and amounts only — no sender evidence is exposed.
func (h *Handler) adminStatus(w http.ResponseWriter, r *http.Request) {
	suspended, err := h.svc.AutoDistributionSuspended(r.Context(), h.db.Pool)
	if err != nil {
		salaryErr(w, err)
		return
	}
	report, err := h.svc.ActivationReport(r.Context(), h.db.Pool)
	if err != nil {
		salaryErr(w, err)
		return
	}
	var driftUsers int
	var totIdent, totUnconf, totDeficit int64
	for _, u := range report {
		if u.HasDrift {
			driftUsers++
		}
		totIdent += u.CounterIdentified
		totUnconf += u.CounterUnconfirmed
		totDeficit += u.CounterDeficit
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"auto_distribution_suspended": suspended,
		"drift_users":                 driftUsers,
		"totals": map[string]any{
			"identified_unconsumed_kobo":  totIdent,
			"unconfirmed_unconsumed_kobo": totUnconf,
			"deficit_kobo":                totDeficit,
		},
		"users": report,
	}})
}
