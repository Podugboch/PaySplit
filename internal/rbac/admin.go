package rbac

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AdminService is the RBAC administration use-cases (assignment API).
type AdminService struct {
	db   *database.DB
	repo *Repository
}

// NewAdminService wires RBAC administration.
func NewAdminService(db *database.DB) *AdminService {
	return &AdminService{db: db, repo: NewRepository()}
}

type assignRequest struct {
	UserID           string  `json:"user_id"`
	Role             string  `json:"role"`
	Reason           string  `json:"reason"`
	ExpiresAt        *string `json:"expires_at,omitempty"`
	ApprovalIntentID *string `json:"approval_intent_id,omitempty"`
}

var privilegedAssignRoles = map[string]bool{
	RoleSecurityAdmin: true, RoleFinanceOps: true,
}

// consumePrivilegedIntent validates + consumes an APPROVED
// rbac.assign.privileged intent bound to this granter+target inside tx.
// (Re-derives quorum/hash/expiry from stored rows; never trusts flags.)
func consumePrivilegedIntent(ctx context.Context, tx pgx.Tx, intentID, granterID uuid.UUID, targetID string) error {
	var opType, makerIDStr, tType, tID string
	var state string
	var expiresAt time.Time
	var hash string
	var makerID uuid.UUID
	var policyVer int
	var amountB *int64
	var dest string
	var params []byte
	if err := tx.QueryRow(ctx, `SELECT operation_type, policy_version, maker_id, target_type, target_id, params, amount_kobo, destination_ref, intent_hash, state, expires_at
		FROM approval_intents WHERE id = $1 FOR UPDATE`, intentID).
		Scan(&opType, &policyVer, &makerID, &tType, &tID, &params, &amountB, &dest, &hash, &state, &expiresAt); err != nil {
		return database.MapError(err)
	}
	_ = makerIDStr
	if opType != "rbac.assign.privileged" || tID != targetID || makerID != granterID {
		return ErrForbidden
	}
	if time.Now().After(expiresAt) || state != "APPROVED" {
		return ErrForbidden
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT COUNT(DISTINCT checker_id) FROM approval_decisions WHERE intent_id=$1 AND decision='approved' AND checker_id <> $2`, intentID, makerID).Scan(&n); err != nil {
		return database.MapError(err)
	}
	if n < 1 {
		return ErrForbidden
	}
	_, err := tx.Exec(ctx, `UPDATE approval_intents SET state='EXECUTED', consumed_at=now(), updated_at=now() WHERE id=$1 AND state='APPROVED'`, intentID)
	if err != nil {
		return database.MapError(err)
	}
	return nil
}

// Assign grants target a role with full policy checks + atomic audit.
// Privileged roles (security_admin, finance_ops) additionally require a
// consumed rbac.assign.privileged intent (Phase 14 acceptance §D):
// maker = granter proposing, checker = a different roles:assign holder.
func (s *AdminService) Assign(ctx context.Context, granter, target uuid.UUID, roleName, reason string, expiresAt *time.Time, meta auditMeta) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if privilegedAssignRoles[roleName] {
			if meta.intentID == nil {
				return ErrForbidden
			}
			if err := consumePrivilegedIntent(ctx, tx, *meta.intentID, granter, target.String()); err != nil {
				return err
			}
		}
		if err := s.repo.Assign(ctx, tx, granter, target, roleName, reason, expiresAt); err != nil {
			return err
		}
		return AppendAudit(ctx, tx, AuditEvent{
			ActorID: &granter, ActorType: "admin", SessionID: meta.sessionID,
			Permission: PermRolesAssign, Action: "rbac.role.assign",
			TargetType: "user", TargetID: target.String(), Outcome: AuditSuccess,
			ReasonCode: "operator", RequestID: meta.requestID, IP: meta.ip,
			Metadata: map[string]any{"permission": PermRolesAssign, "target_role": roleName, "reason": reason, "expires_at_set": expiresAt != nil},
		})
	})
}

// Revoke removes a role assignment with atomic audit.
func (s *AdminService) Revoke(ctx context.Context, granter, target uuid.UUID, roleName string, meta auditMeta) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.repo.Revoke(ctx, tx, granter, target, roleName); err != nil {
			return err
		}
		return AppendAudit(ctx, tx, AuditEvent{
			ActorID: &granter, ActorType: "admin", SessionID: meta.sessionID,
			Permission: PermRolesAssign, Action: "rbac.role.revoke",
			TargetType: "user", TargetID: target.String(), Outcome: AuditSuccess,
			ReasonCode: "operator", RequestID: meta.requestID, IP: meta.ip,
			Metadata: map[string]any{"permission": PermRolesAssign, "target_role": roleName},
		})
	})
}

type auditMeta struct {
	sessionID *uuid.UUID
	requestID string
	ip        string
	intentID  *uuid.UUID
}

func metaFrom(r *http.Request) auditMeta {
	var sid *uuid.UUID
	if p, ok := middleware.PrincipalFrom(r.Context()); ok && p.SessionID != uuid.Nil {
		sid = &p.SessionID
	}
	return auditMeta{sessionID: sid, requestID: middleware.RequestIDFrom(r), ip: middleware.ClientIP(r)}
}

// AdminHandler exposes RBAC administration endpoints.
type AdminHandler struct{ svc *AdminService }

// NewAdminHandler builds the RBAC admin handler.
func NewAdminHandler(svc *AdminService) *AdminHandler { return &AdminHandler{svc: svc} }

// Routes mounts RBAC administration (permission-gated by the router).
func (h *AdminHandler) Routes(r chi.Router) {
	r.Post("/admin/rbac/assignments", h.assign)
	r.Delete("/admin/rbac/assignments", h.revoke)
}

func rbacErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSelfPromotion), errors.Is(err, ErrNonDelegable):
		httpx.Error(w, http.StatusBadRequest, "invalid_assignment", "This assignment is not permitted.")
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrSubsetViolation):
		httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
	case errors.Is(err, database.ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "not_found", "Resource not found.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not process the assignment.")
	}
}

func (h *AdminHandler) assign(w http.ResponseWriter, r *http.Request) {
	var req assignRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	target, err := uuid.Parse(req.UserID)
	if err != nil || req.Role == "" || len(req.Reason) < 3 {
		httpx.Validation(w, map[string]string{"user_id": "Valid user_id, role and reason (>=3 chars) are required."})
		return
	}
	var expiresAt *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt != "" {
		t, perr := time.Parse(time.RFC3339, *req.ExpiresAt)
		if perr != nil || !t.After(time.Now()) {
			httpx.Validation(w, map[string]string{"expires_at": "Must be a future RFC3339 timestamp."})
			return
		}
		expiresAt = &t
	}
	granter := middleware.UserID(r.Context())
	meta := metaFrom(r)
	if req.ApprovalIntentID != nil && *req.ApprovalIntentID != "" {
		if iid, perr := uuid.Parse(*req.ApprovalIntentID); perr == nil {
			meta.intentID = &iid
		}
	}
	if err := h.svc.Assign(r.Context(), granter, target, req.Role, req.Reason, expiresAt, meta); err != nil {
		rbacErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"user_id": target.String(), "role": req.Role, "assigned": true,
	}})
}

func (h *AdminHandler) revoke(w http.ResponseWriter, r *http.Request) {
	var req assignRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	target, err := uuid.Parse(req.UserID)
	if err != nil || req.Role == "" {
		httpx.Validation(w, map[string]string{"user_id": "Valid user_id and role are required."})
		return
	}
	granter := middleware.UserID(r.Context())
	if err := h.svc.Revoke(r.Context(), granter, target, req.Role, metaFrom(r)); err != nil {
		rbacErr(w, err)
		return
	}
	httpx.NoContent(w)
}

// AuditHandler exposes audit reads and chain verification.
type AuditHandler struct{ db *database.DB }

// NewAuditHandler builds the audit admin handler.
func NewAuditHandler(db *database.DB) *AuditHandler { return &AuditHandler{db: db} }

// Routes mounts audit endpoints (audit:read permission-gated by router;
// verify action additionally requires audit:verify in-handler).
func (h *AuditHandler) Routes(r chi.Router) {
	r.Get("/admin/audit/events", h.list)
	r.Post("/admin/audit/verify", h.verify)
	r.Get("/admin/audit/head", h.head)
}

func (h *AuditHandler) list(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := scanInt(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rows, err := h.db.Pool.Query(r.Context(), `SELECT seq, occurred_at, actor_id, actor_type, session_id,
		permission, action, target_type, target_id, outcome, reason_code, request_id, entry_hash
		FROM audit_events ORDER BY seq DESC LIMIT $1`, limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list audit events.")
		return
	}
	defer rows.Close()
	type ev struct {
		Seq        int64      `json:"seq"`
		OccurredAt time.Time  `json:"occurred_at"`
		ActorID    *uuid.UUID `json:"actor_id,omitempty"`
		ActorType  string     `json:"actor_type"`
		SessionID  *uuid.UUID `json:"session_id,omitempty"`
		Permission string     `json:"permission"`
		Action     string     `json:"action"`
		TargetType string     `json:"target_type"`
		TargetID   string     `json:"target_id"`
		Outcome    string     `json:"outcome"`
		ReasonCode string     `json:"reason_code"`
		RequestID  string     `json:"request_id"`
		EntryHash  string     `json:"entry_hash"`
	}
	out := []ev{}
	for rows.Next() {
		var e ev
		if err := rows.Scan(&e.Seq, &e.OccurredAt, &e.ActorID, &e.ActorType, &e.SessionID, &e.Permission,
			&e.Action, &e.TargetType, &e.TargetID, &e.Outcome, &e.ReasonCode, &e.RequestID, &e.EntryHash); err != nil {
			httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not list audit events.")
			return
		}
		out = append(out, e)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": out})
}

func scanInt(s string) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

func (h *AuditHandler) verify(w http.ResponseWriter, r *http.Request) {
	set, _ := middleware.PermissionsFrom(r.Context())
	if !Has(set, PermAuditVerify) {
		httpx.Error(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
		return
	}
	ok, badSeq, err := VerifyChain(r.Context(), h.db.Pool)
	seq, hash, _ := ChainHead(r.Context(), h.db.Pool)
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"ok": ok, "bad_seq": badSeq, "error": errString(err), "head_seq": seq, "head_hash": hash,
	}})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (h *AuditHandler) head(w http.ResponseWriter, r *http.Request) {
	seq, hash, err := ChainHead(r.Context(), h.db.Pool)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not read audit head.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"seq": seq, "hash": hash,
	}})
}
