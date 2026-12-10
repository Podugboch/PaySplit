package routing

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/risk"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AdminService abstracts what the admin HTTP handler needs, so handlers can
// be tested without a full descriptor builder.
type AdminService interface {
	Descriptors(r *http.Request) ([]Descriptor, error)
}

// AdminHandler exposes routing administration. It must be mounted behind
// administrator authentication (app does so). It can inspect eligibility,
// funding and history and temporarily disable a provider. It deliberately
// offers NO operation that forces failover, moves a submitted attempt or
// bypasses unknown-outcome safeguards.
type AdminHandler struct {
	db           *database.DB
	repo         *Repository
	engine       *Engine
	services     AdminService
	approvalsSvc *approvals.Service
	riskSvc      *risk.Service
}

// SetRisk wires the Phase 16 risk overlay (§K): start-actions
// (enable, passed verification, funding) are additionally
// risk-assessed BEFORE maker-checker intent consumption (refusals
// never burn evidence). Protective disable/revocation paths never
// consult the overlay and cannot be blocked by heuristics.
func (h *AdminHandler) SetRisk(svc *risk.Service) { h.riskSvc = svc }

func (h *AdminHandler) riskRefused(w http.ResponseWriter, r *http.Request, opType, provider string) bool {
	if h.riskSvc == nil {
		return false
	}
	uid := middleware.UserID(r.Context())
	res, err := h.riskSvc.AssessStandalone(r.Context(), risk.OpInput{
		OperationType: "provider_routing_change", OperationID: provider,
		OperationInstance: "routing:" + opType + ":" + provider + ":" + uuid.NewString(),
		UserID:            uid, SessionID: sessionPtr(r), AmountKobo: 0,
	})
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "risk_unavailable", "Risk authorization is unavailable.")
		return true
	}
	if !res.Allowed() {
		code := "risk_blocked"
		if res.EffectiveDecision != risk.DecisionBlock {
			code = "risk_hold"
		}
		httpx.Error(w, http.StatusConflict, code, "This routing change is refused by risk policy.")
		return true
	}
	return false
}

// approvalIntentFromBody extracts approval_intent_id (uuid string) from a decoded JSON body.
func approvalIntentFromBody(body map[string]any) *uuid.UUID {
	v, _ := body["approval_intent_id"].(string)
	if v == "" {
		return nil
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return nil
	}
	return &id
}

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

// NewAdminHandler wires the routing admin handler.
func NewAdminHandler(db *database.DB, repo *Repository, engine *Engine, services AdminService) *AdminHandler {
	return &AdminHandler{db: db, repo: repo, engine: engine, services: services, approvalsSvc: approvals.NewService(db)}
}

// Routes mounts admin routing endpoints.
// ReadRoutes mounts routing evidence reads (permission-gated by router).
func (h *AdminHandler) ReadRoutes(r chi.Router) {
	r.Get("/admin/routing/status", h.status)
	r.Get("/admin/routing/decisions", h.decisions)
	r.Get("/admin/routing/decisions/{id}", h.decision)
	r.Get("/admin/routing/failovers", h.failovers)
	r.Get("/admin/routing/queued-payouts", h.queued)
	r.Get("/admin/routing/unresolved", h.unresolved)
}

// VerifyRoutes mounts provider verification recording (routing:verify).
func (h *AdminHandler) VerifyRoutes(r chi.Router) {
	r.Post("/admin/routing/providers/{provider}/verify", h.verify)
}

// FundingRoutes mounts funding snapshot recording (routing:funding:record).
func (h *AdminHandler) FundingRoutes(r chi.Router) {
	r.Post("/admin/routing/funding-snapshots", h.fundingSnapshot)
}

// ControlRoutes mounts provider enable/disable (routing:control).
func (h *AdminHandler) ControlRoutes(r chi.Router) {
	r.Post("/admin/routing/providers/{provider}/disable", h.disable)
	r.Post("/admin/routing/providers/{provider}/enable", h.enable)
}

func (h *AdminHandler) status(w http.ResponseWriter, r *http.Request) {
	if h.services == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "routing_unavailable", "Routing status is unavailable.")
		return
	}
	ds, err := h.services.Descriptors(r)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load provider routing status.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"auto_failover_enabled": h.engine != nil && h.engine.Config().Enabled,
		"primary_provider":      h.engine.Config().PrimaryProvider,
		"secondary_provider":    h.engine.Config().SecondaryProvider,
		"max_failover_attempts": h.engine.Config().MaxFailoverAttempts,
		"funding_freshness":     h.engine.Config().FundingFreshness.String(),
		"providers":             ds,
	}})
}

func parseLimit(r *http.Request) int {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	return limit
}

func (h *AdminHandler) decisions(w http.ResponseWriter, r *http.Request) {
	var intentID *uuid.UUID
	if v := r.URL.Query().Get("intent_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid intent id.")
			return
		}
		intentID = &id
	}
	items, err := h.repo.ListDecisions(r.Context(), h.db.Pool, intentID, false, parseLimit(r))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list routing decisions.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

func (h *AdminHandler) failovers(w http.ResponseWriter, r *http.Request) {
	items, err := h.repo.ListDecisions(r.Context(), h.db.Pool, nil, true, parseLimit(r))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list failovers.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": items})
}

func (h *AdminHandler) decision(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid decision id.")
		return
	}
	d, err := h.repo.GetDecision(r.Context(), h.db.Pool, id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			httpx.Error(w, http.StatusNotFound, "not_found", "Routing decision not found.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load routing decision.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": d})
}

// queued lists payouts/intents awaiting routing or submission. It never
// exposes account numbers (bank codes are not selected).
func (h *AdminHandler) queued(w http.ResponseWriter, r *http.Request) {
	type row struct {
		IntentID   uuid.UUID  `json:"intent_id"`
		PayoutID   *uuid.UUID `json:"payout_id,omitempty"`
		State      string     `json:"state"`
		Provider   *string    `json:"provider,omitempty"`
		AmountKobo int64      `json:"amount_kobo"`
		UpdatedAt  string     `json:"updated_at"`
	}
	rows, err := h.db.Pool.Query(r.Context(), `SELECT id, payout_id, state, provider, amount_kobo, updated_at::text
		FROM payment_intents WHERE state IN ('created','submitted','processing','unknown')
		ORDER BY updated_at LIMIT $1`, parseLimit(r))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list queued payouts.")
		return
	}
	defer rows.Close()
	out := make([]row, 0)
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.IntentID, &x.PayoutID, &x.State, &x.Provider, &x.AmountKobo, &x.UpdatedAt); err != nil {
			httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list queued payouts.")
			return
		}
		out = append(out, x)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": out})
}

// unresolved lists ambiguous/nonterminal intents plus open discrepancies.
// Operators review these; no endpoint here can force settlement.
func (h *AdminHandler) unresolved(w http.ResponseWriter, r *http.Request) {
	var unknownCount, processingCount, discrepancies int64
	_ = h.db.Pool.QueryRow(r.Context(), `SELECT
		(SELECT COUNT(*) FROM payment_intents WHERE state = 'unknown'),
		(SELECT COUNT(*) FROM payment_intents WHERE state IN ('submitted','processing')),
		(SELECT COUNT(*) FROM financial_discrepancies WHERE status = 'open')`).
		Scan(&unknownCount, &processingCount, &discrepancies)
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"unknown_outcomes":    unknownCount,
		"nonterminal_intents": processingCount,
		"open_discrepancies":  discrepancies,
		"note":                "Ambiguous outcomes stay attached to their original provider until that provider (or a signed webhook from it) gives an authoritative answer. Funds remain reserved.",
	}})
}

func decodeBody(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	var body map[string]any
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Invalid request body.")
		return nil, false
	}
	return body, true
}

func (h *AdminHandler) setStatus(w http.ResponseWriter, r *http.Request, mode string) {
	provider := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "provider")))
	if provider == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_provider", "Provider is required.")
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	actor := middleware.UserID(r.Context()).String()
	cur, err := h.repo.GetProviderStatus(r.Context(), h.db.Pool, provider)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not update provider status.")
		return
	}
	switch mode {
	case "disable":
		cur.AdminDisabled = true
		if reason, ok := body["reason"].(string); ok {
			cur.DisabledReason = &reason
		}
	case "enable":
		// Phase 14: re-enabling is a start-action requiring consumed dual
		// approval (routing.enable intent). Does not verify the provider.
		intentID := approvalIntentFromBody(body)
		if intentID == nil {
			httpx.Error(w, http.StatusBadRequest, "approval_required", "Enabling a provider requires an approved routing.enable intent (maker-checker).")
			return
		}
		cur.AdminDisabled = false
		cur.DisabledReason = nil
	case "verify":
		// F4: verification is evidence-based. A bare {"verified":true}
		// boolean is rejected; scoped evidence must be recorded.
		h.handleVerify(w, r, provider, body, actor, cur)
		return
	}
	cur.UpdatedBy = &actor
	uid := middleware.UserID(r.Context())
	if mode == "enable" && h.riskRefused(w, r, "routing.enable", provider) {
		return
	}
	err = rbac.PrivilegedTx(r.Context(), h.db, rbac.NewRepository(), uid,
		rbac.PermRoutingControl, "routing.provider."+mode, "provider", provider,
		middleware.RequestIDFrom(r), middleware.ClientIP(r),
		map[string]any{"provider": provider, "status": mode},
		func(tx pgx.Tx) error {
			if mode == "enable" {
				intentID := approvalIntentFromBody(body)
				if err := h.approvalsSvc.ConsumeForRoutingEnableX(r.Context(), tx, *intentID, provider, uid, sessionPtr(r)); err != nil {
					return err
				}
			}
			// R-44: every provider control change bumps the generation,
			// so enable approvals bound to older generations go stale.
			if mode == "enable" || mode == "disable" {
				if err := approvals.BumpProviderGeneration(r.Context(), tx, provider); err != nil {
					return err
				}
			}
			return h.repo.UpsertProviderStatus(r.Context(), tx, cur)
		})
	if err != nil {
		if err == rbac.ErrForbidden {
			httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not update provider status.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": cur})
}

// handleVerify records scoped verification evidence for a provider.
// Required fields: environment (sandbox|production), capability
// (e.g. transfer_initiation), method, result (passed|failed),
// evidence_ref (opaque reference to the evidence — never a credential).
// Optional: verified_at, expires_at (RFC3339). An explicit legacy
// {"verified":false} records a failed revocation evidence for
// transfer_initiation in the provider's actual environment.
func (h *AdminHandler) handleVerify(w http.ResponseWriter, r *http.Request, provider string, body map[string]any, actor string, cur ProviderStatus) {
	ctx := r.Context()
	strField := func(key string) string {
		if v, ok := body[key].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	result := strings.ToLower(strField("result"))
	if result == "" {
		if v, ok := body["verified"].(bool); ok && !v {
			env, okEnv := h.providerEnvironment(r, provider)
			if !okEnv {
				env = strings.ToLower(strField("environment"))
			}
			if env != "sandbox" && env != "production" {
				httpx.Error(w, http.StatusBadRequest, "evidence_required", "Revocation requires environment (sandbox|production) or a resolvable provider descriptor.")
				return
			}
			ev := VerificationEvidence{
				Provider: provider, Environment: env, Capability: string(gateway.CapTransferInitiation),
				Method: "admin_revocation", Result: "failed",
				EvidenceRef: "admin-revocation:" + actor, VerifiedAt: time.Now().UTC(), Actor: actor,
			}
			if err := h.repo.RecordVerificationEvidence(ctx, h.db.Pool, ev); err != nil {
				httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not record verification evidence.")
				return
			}
			cur.Verified = false
			cur.UpdatedBy = &actor
			if err := h.repo.UpsertProviderStatus(ctx, h.db.Pool, cur); err != nil {
				httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not update provider status.")
				return
			}
			httpx.JSON(w, http.StatusOK, map[string]any{"data": cur})
			return
		}
		httpx.Error(w, http.StatusBadRequest, "evidence_required", "Provider verification requires scoped evidence: environment, capability, method, result (passed|failed), evidence_ref, optional verified_at/expires_at (RFC3339). A boolean flag alone cannot verify a provider.")
		return
	}
	if result != "passed" && result != "failed" {
		httpx.Error(w, http.StatusBadRequest, "invalid_evidence", "result must be passed or failed.")
		return
	}
	env := strings.ToLower(strField("environment"))
	if env != "sandbox" && env != "production" {
		httpx.Error(w, http.StatusBadRequest, "invalid_evidence", "environment must be sandbox or production.")
		return
	}
	capability := strField("capability")
	method := strField("method")
	evidenceRef := strField("evidence_ref")
	if capability == "" || len(capability) > 64 || method == "" || evidenceRef == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_evidence", "capability, method and evidence_ref are required and must be non-empty.")
		return
	}
	verifiedAt := time.Now().UTC()
	if v := strField("verified_at"); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_evidence", "verified_at must be RFC3339.")
			return
		}
		verifiedAt = ts.UTC()
	}
	var expiresAt *time.Time
	if v := strField("expires_at"); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_evidence", "expires_at must be RFC3339.")
			return
		}
		expiresAt = &ts
	}
	ev := VerificationEvidence{
		Provider: provider, Environment: env, Capability: capability,
		Method: method, Result: result, EvidenceRef: evidenceRef,
		VerifiedAt: verifiedAt, ExpiresAt: expiresAt, Actor: actor,
	}
	// Phase 14: a PASSED verification enables money routing — mandatory
	// dual approval (routing.verify intent consumed in this tx). Failed
	// results are stop-actions and stay single-actor.
	uid := middleware.UserID(r.Context())
	if result == "passed" {
		intentID := approvalIntentFromBody(body)
		if intentID == nil {
			httpx.Error(w, http.StatusBadRequest, "approval_required", "Recording passed verification requires an approved routing.verify intent (maker-checker).")
			return
		}
		if h.riskRefused(w, r, "routing.verify", provider) {
			return
		}
		err := rbac.PrivilegedTx(ctx, h.db, rbac.NewRepository(), uid,
			rbac.PermRoutingVerify, "routing.verify", "provider", provider,
			middleware.RequestIDFrom(r), middleware.ClientIP(r),
			map[string]any{"provider": provider, "status": result},
			func(tx pgx.Tx) error {
				if err := h.approvalsSvc.ConsumeForOperationX(ctx, tx, *intentID, "routing.verify", provider, uid, sessionPtr(r)); err != nil {
					return err
				}
				if err := h.repo.RecordVerificationEvidence(ctx, tx, ev); err != nil {
					return err
				}
				valid, _ := h.repo.HasValidVerification(ctx, tx, provider, env, capability, time.Now().UTC())
				cur.Verified = valid
				cur.UpdatedBy = &actor
				return h.repo.UpsertProviderStatus(ctx, tx, cur)
			})
		if err != nil {
			if err == rbac.ErrForbidden {
				httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
				return
			}
			httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not record verification evidence.")
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"provider_status": cur,
			"evidence": map[string]any{
				"provider": provider, "environment": env, "capability": capability,
				"method": method, "result": result, "evidence_ref": evidenceRef,
				"verified_at": verifiedAt.Format(time.RFC3339), "scope_valid": cur.Verified,
			},
		}})
		return
	}
	if err := h.repo.RecordVerificationEvidence(ctx, h.db.Pool, ev); err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not record verification evidence.")
		return
	}
	// Display flag mirrors whether valid transfer evidence now exists for
	// the RECORDED scope; routing itself always re-derives from evidence.
	valid, _ := h.repo.HasValidVerification(ctx, h.db.Pool, provider, env, capability, time.Now().UTC())
	cur.Verified = valid
	cur.UpdatedBy = &actor
	if err := h.repo.UpsertProviderStatus(ctx, h.db.Pool, cur); err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not update provider status.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"provider_status": cur,
		"evidence": map[string]any{
			"provider": provider, "environment": env, "capability": capability,
			"method": method, "result": result, "evidence_ref": evidenceRef,
			"verified_at": verifiedAt.Format(time.RFC3339),
			"scope_valid": valid,
		},
	}})
}

// providerEnvironment derives the provider's actual environment from its
// routing descriptor (sandbox host / test key), for revocation records.
func (h *AdminHandler) providerEnvironment(r *http.Request, provider string) (string, bool) {
	if h.services == nil {
		return "", false
	}
	ds, err := h.services.Descriptors(r)
	if err != nil {
		return "", false
	}
	for _, d := range ds {
		if d.Name == provider {
			if d.IsSandbox {
				return "sandbox", true
			}
			return "production", true
		}
	}
	return "", false
}

func (h *AdminHandler) disable(w http.ResponseWriter, r *http.Request) { h.setStatus(w, r, "disable") }
func (h *AdminHandler) enable(w http.ResponseWriter, r *http.Request)  { h.setStatus(w, r, "enable") }
func (h *AdminHandler) verify(w http.ResponseWriter, r *http.Request)  { h.setStatus(w, r, "verify") }

func (h *AdminHandler) fundingSnapshot(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	provider, _ := body["provider"].(string)
	currency, _ := body["currency"].(string)
	if strings.TrimSpace(provider) == "" {
		provider = h.engine.Config().SecondaryProvider
	}
	if strings.TrimSpace(currency) == "" {
		currency = "NGN"
	}
	availF, _ := body["available_kobo"].(float64)
	feeF, _ := body["fee_kobo"].(float64)
	actor := middleware.UserID(r.Context()).String()
	uid := middleware.UserID(r.Context())
	// Phase 14 acceptance: funding recording feeds routing eligibility —
	// mandatory dual approval (routing.funding intent consumed in-tx).
	intentID := approvalIntentFromBody(body)
	if intentID == nil {
		httpx.Error(w, http.StatusBadRequest, "approval_required", "Recording a funding snapshot requires an approved routing.funding intent (maker-checker).")
		return
	}
	if h.riskRefused(w, r, "routing.funding", strings.ToLower(provider)) {
		return
	}
	err := rbac.PrivilegedTx(r.Context(), h.db, rbac.NewRepository(), uid,
		rbac.PermRoutingFundingRecord, "routing.funding.record", "provider", strings.ToLower(provider),
		middleware.RequestIDFrom(r), middleware.ClientIP(r),
		map[string]any{"provider": strings.ToLower(provider)},
		func(tx pgx.Tx) error {
			if err := h.approvalsSvc.ConsumeForOperationX(r.Context(), tx, *intentID, "routing.funding", strings.ToLower(provider), uid, sessionPtr(r)); err != nil {
				return err
			}
			return h.repo.UpsertFundingSnapshot(r.Context(), tx, strings.ToLower(provider),
				strings.ToUpper(currency), int64(availF), int64(feeF), "admin:"+actor)
		})
	if err != nil {
		if err == rbac.ErrForbidden {
			httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not record funding snapshot.")
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"recorded": true,
		"note": "Snapshot recorded from administrator-supplied authoritative observation. It expires by freshness TTL and is never a substitute for provider reconciliation."})
}
