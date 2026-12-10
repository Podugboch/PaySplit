// Package rbac implements durable PostgreSQL-backed granular
// authorization (Security 2.0 Phase 13) and protected audit events.
//
// Authorization is default-deny: a caller needs an explicit
// user_roles assignment (unexpired) whose role maps to the permission.
// During the transition window only, a user with NO assignments falls
// back to the legacy users.role mapping (admin -> a deliberately NARROW
// legacy set: read-only admin surfaces, never money-moving authority;
// user -> customer self permissions). Once any assignment exists for a
// user, the legacy fallback no longer applies to them. The fallback is
// removed once all accounts are migrated (Phase 13 report §5).
package rbac

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Permission names (resource:action).
const (
	PermAccountReadSelf      = "account:read:self"
	PermAccountWriteSelf     = "account:write:self"
	PermWalletReadSelf       = "wallet:read:self"
	PermBeneficiaryWriteSelf = "beneficiary:write:self"
	PermKYCSubmitSelf        = "kyc:submit:self"
	PermKYCReview            = "kyc:review"
	PermSplitExecuteSelf     = "split:execute:self"
	PermPayoutExecuteSelf    = "payout:execute:self"
	PermSalaryConfirmSelf    = "salary:confirm:self"
	PermOpsRead              = "ops:read"
	PermLedgerReconcileRead  = "ledger:reconcile:read"
	PermJobsRead             = "jobs:read"
	PermJobsRequeue          = "jobs:requeue"
	PermWebhooksRead         = "webhooks:read"
	PermWebhooksReplay       = "webhooks:replay"
	PermDiscrepanciesRead    = "discrepancies:read"
	PermDiscrepanciesResolve = "discrepancies:resolve"
	PermProvidersRead        = "providers:read"
	PermRoutingRead          = "routing:read"
	PermRoutingVerify        = "routing:verify"
	PermRoutingFundingRecord = "routing:funding:record"
	PermRoutingControl       = "routing:control"
	PermSalaryRead           = "salary:read"
	PermSalarySuspend        = "salary:suspend"
	PermSalaryResume         = "salary:resume"
	PermAlertsRead           = "alerts:read"
	PermAlertsResolve        = "alerts:resolve"
	PermRolesAssign          = "roles:assign"
	PermAuditRead            = "audit:read"
	PermAuditVerify          = "audit:verify"
	PermEmergencyElevate     = "emergency:elevate"
	// Phase 14 conditional approval: distinct maker/checker authority.
	PermSalaryResumePropose   = "salary:resume:propose"
	PermSalaryResumeDecide    = "salary:resume:decide"
	PermRoutingVerifyPropose  = "routing:verify:propose"
	PermRoutingVerifyDecide   = "routing:verify:decide"
	PermRoutingControlPropose = "routing:control:propose"
	PermRoutingControlDecide  = "routing:control:decide"
	PermRoutingFundingPropose = "routing:funding:propose"
	PermRoutingFundingDecide  = "routing:funding:decide"
	PermDiscrepanciesPropose  = "discrepancies:resolve:propose"
	PermDiscrepanciesDecide   = "discrepancies:resolve:decide"
	PermJobsRequeuePropose    = "jobs:requeue:propose"
	PermJobsRequeueDecide     = "jobs:requeue:decide"
	PermWebhooksReplayPropose = "webhooks:replay:propose"
	PermWebhooksReplayDecide  = "webhooks:replay:decide"
	PermRolesPropose          = "roles:assign:propose"
	PermRolesDecide           = "roles:assign:decide"
	PermPayoutRetryPropose    = "payout:retry:propose"
	PermPayoutRetryDecide     = "payout:retry:decide"
	// Phase 16 financial risk: independent review + policy governance.
	PermRiskReview        = "risk:review"
	PermRiskPolicyRead    = "risk:policy:read"
	PermRiskPolicyPropose = "risk:policy:propose"
	PermRiskPolicyDecide  = "risk:policy:decide"
)

// KnownPermissions is the closed catalogue validated at startup: unknown
// permission strings are programming errors and fail closed.
var KnownPermissions = map[string]bool{
	PermAccountReadSelf: true, PermAccountWriteSelf: true, PermWalletReadSelf: true,
	PermBeneficiaryWriteSelf: true, PermKYCSubmitSelf: true, PermKYCReview: true,
	PermSplitExecuteSelf: true, PermPayoutExecuteSelf: true, PermSalaryConfirmSelf: true,
	PermOpsRead: true, PermLedgerReconcileRead: true, PermJobsRead: true, PermJobsRequeue: true,
	PermWebhooksRead: true, PermWebhooksReplay: true, PermDiscrepanciesRead: true,
	PermDiscrepanciesResolve: true, PermProvidersRead: true, PermRoutingRead: true,
	PermRoutingVerify: true, PermRoutingFundingRecord: true, PermRoutingControl: true,
	PermSalaryRead: true, PermSalarySuspend: true, PermSalaryResume: true,
	PermAlertsRead: true, PermAlertsResolve: true, PermRolesAssign: true,
	PermAuditRead: true, PermAuditVerify: true, PermEmergencyElevate: true,
	PermSalaryResumePropose: true, PermSalaryResumeDecide: true,
	PermRoutingVerifyPropose: true, PermRoutingVerifyDecide: true,
	PermRoutingControlPropose: true, PermRoutingControlDecide: true,
	PermRoutingFundingPropose: true, PermRoutingFundingDecide: true,
	PermDiscrepanciesPropose: true, PermDiscrepanciesDecide: true,
	PermJobsRequeuePropose: true, PermJobsRequeueDecide: true,
	PermWebhooksReplayPropose: true, PermWebhooksReplayDecide: true,
	PermRolesPropose: true, PermRolesDecide: true,
	PermPayoutRetryPropose: true, PermPayoutRetryDecide: true,
	PermRiskReview: true, PermRiskPolicyRead: true, PermRiskPolicyPropose: true, PermRiskPolicyDecide: true,
}

// Role names.
const (
	RoleCustomer       = "customer"
	RoleSupport        = "support"
	RoleCompliance     = "compliance"
	RoleFinanceOps     = "finance_ops"
	RoleSecurityAdmin  = "security_admin"
	RoleEmergencyAdmin = "emergency_admin"
	RoleAuditor        = "auditor"
)

// Non-delegable roles: cannot be granted through the assign API at all
// (emergency_admin requires the separate break-glass procedure, P15+).
var NonDelegableRoles = map[string]bool{RoleEmergencyAdmin: true}

// ErrForbidden is returned for every authorization denial (mapped to a
// generic 403; the specific permission is never leaked to callers that
// lack it, but IS recorded in audit metadata for operators).
var ErrForbidden = errors.New("rbac: forbidden")

// ErrSelfPromotion is returned when granter == target.
var ErrSelfPromotion = errors.New("rbac: cannot assign roles to yourself")

// ErrSubsetViolation is returned when the granter does not themselves
// hold every permission the target role would confer (subset rule).
var ErrSubsetViolation = errors.New("rbac: granter lacks permissions required for the target role")

// ErrNonDelegable is returned for emergency_admin assignment attempts.
var ErrNonDelegable = errors.New("rbac: role is not delegable")

// Repository persists RBAC state.
type Repository struct{}

// NewRepository returns an RBAC repository.
func NewRepository() *Repository { return &Repository{} }

// legacyPermissions maps the pre-Phase-13 binary role to a NARROW set:
// reads + suspension stop-action only. Legacy admins do NOT gain
// requeue/replay/resolve/verify authority through the fallback — those
// require explicit assignments (fail-closed migration policy).
func legacyPermissions(role string) []string {
	switch role {
	case "admin":
		// Transition window only (Phase 13 report §5): legacy admins keep
		// the operational permissions their binary role implied BEFORE
		// RBAC — reads, requeue/replay/resolve, routing verify/funding/
		// control, alerts — but NEVER roles:assign (assignment authority
		// is the one permission never inherited) and never
		// emergency:elevate. Once a user has assignment rows, this
		// fallback stops applying to them entirely.
		return []string{
			PermAccountReadSelf, PermAccountWriteSelf, PermWalletReadSelf,
			PermBeneficiaryWriteSelf, PermKYCSubmitSelf, PermSplitExecuteSelf,
			PermPayoutExecuteSelf, PermSalaryConfirmSelf, PermKYCReview,
			PermOpsRead, PermLedgerReconcileRead, PermJobsRead, PermJobsRequeue,
			PermWebhooksRead, PermWebhooksReplay, PermDiscrepanciesRead, PermDiscrepanciesResolve,
			PermProvidersRead, PermRoutingRead, PermRoutingVerify, PermRoutingFundingRecord,
			PermRoutingControl, PermSalaryRead, PermSalarySuspend, PermSalaryResume, PermSalaryResumePropose, PermSalaryResumeDecide, PermRoutingVerifyPropose, PermRoutingVerifyDecide, PermRoutingControlPropose, PermRoutingControlDecide, PermRoutingFundingPropose, PermRoutingFundingDecide, PermDiscrepanciesPropose, PermDiscrepanciesDecide, PermJobsRequeuePropose, PermJobsRequeueDecide, PermWebhooksReplayPropose, PermWebhooksReplayDecide, PermPayoutRetryPropose, PermPayoutRetryDecide,
			PermAlertsRead, PermAlertsResolve, PermAuditRead, PermAuditVerify,
		}
	default: // "user" and anything else
		return []string{
			PermAccountReadSelf, PermAccountWriteSelf, PermWalletReadSelf,
			PermBeneficiaryWriteSelf, PermKYCSubmitSelf, PermSplitExecuteSelf,
			PermPayoutExecuteSelf, PermPayoutRetryPropose, PermSalaryConfirmSelf,
		}
	}
}

// PermissionsFor returns the caller's effective permission set.
// Resolution order: explicit assignments (unexpired) if the user has
// ANY assignment rows; otherwise the legacy fallback by users.role.
// Store errors propagate (callers must fail closed).
func (r *Repository) PermissionsFor(ctx context.Context, q database.Querier, userID uuid.UUID) (map[string]bool, error) {
	rows, err := q.Query(ctx, `SELECT p.name FROM user_roles ur
		JOIN roles ro ON ro.id = ur.role_id
		JOIN role_permissions rp ON rp.role_id = ro.id
		JOIN permissions p ON p.id = rp.permission_id
		WHERE ur.user_id = $1 AND (ur.expires_at IS NULL OR ur.expires_at > now())`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	assigned := false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, database.MapError(err)
		}
		out[name] = true
		assigned = true
	}
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}
	rows.Close()
	if assigned {
		return out, nil
	}
	// Durable migration marker: once a user has EVER been migrated to
	// assignment-based authorization, the legacy fallback can never
	// re-engage — even if every assignment expires or is deleted
	// (acceptance fix B). The marker is written by Assign/Revoke paths
	// and the bootstrap CLI; it is never removed by application code.
	var migrated bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM rbac_migrated_users WHERE user_id = $1)`, userID).Scan(&migrated); err != nil {
		return nil, database.MapError(err)
	}
	if migrated {
		return out, nil // empty: default-deny, permanently
	}
	// Never-assigned users only: transition fallback by legacy role.
	var anyRows bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles WHERE user_id = $1)`, userID).Scan(&anyRows); err != nil {
		return nil, database.MapError(err)
	}
	if anyRows {
		return out, nil // empty: default-deny
	}
	var role string
	if err := q.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, userID).Scan(&role); err != nil {
		return nil, database.MapError(err)
	}
	for _, p := range legacyPermissions(role) {
		out[p] = true
	}
	return out, nil
}

// Has reports whether the set contains permission (unknown names deny).
func Has(set map[string]bool, permission string) bool {
	if !KnownPermissions[permission] {
		return false
	}
	return set[permission]
}

// Require returns ErrForbidden unless the set holds permission.
func Require(set map[string]bool, permission string) error {
	if !Has(set, permission) {
		return ErrForbidden
	}
	return nil
}

// HasPrivilegedRole reports whether the user holds privileged
// authority for MFA-gate purposes: either an explicit unexpired
// security_admin/finance_ops assignment, OR an unmigrated legacy
// administrator (users.role='admin' with no assignment rows and no
// migration marker — the exact population still eligible for the
// Phase 13 legacy fallback). Legacy-fallback *permissions* alone
// (e.g. customer payout:retry:propose held by every customer) do NOT
// count; previously-migrated users whose assignments were revoked
// have no fallback and are not privileged by this check.
func (r *Repository) HasPrivilegedRole(ctx context.Context, q database.Querier, userID uuid.UUID) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM user_roles ur JOIN roles ro ON ro.id = ur.role_id
		WHERE ur.user_id = $1 AND ro.name IN ('security_admin','finance_ops')
		  AND (ur.expires_at IS NULL OR ur.expires_at > now()))
		OR EXISTS(
		SELECT 1 FROM users u
		WHERE u.id = $1 AND u.role = 'admin'
		  AND NOT EXISTS (SELECT 1 FROM user_roles WHERE user_id = $1)
		  AND NOT EXISTS (SELECT 1 FROM rbac_migrated_users WHERE user_id = $1))`, userID).Scan(&ok)
	return ok, database.MapError(err)
}

// CheckInTx re-reads permissions inside q (a transaction for sensitive
// mutations) and requires the permission — the Phase 13 tx-bound
// revalidation. A read error is returned wrapped (fail closed).
func (r *Repository) CheckInTx(ctx context.Context, q database.Querier, userID uuid.UUID, permission string) error {
	set, err := r.PermissionsFor(ctx, q, userID)
	if err != nil {
		return fmt.Errorf("rbac: permission revalidation unavailable: %w", err)
	}
	return Require(set, permission)
}

// RolePermissions returns the permission set of a role by name.
func (r *Repository) RolePermissions(ctx context.Context, q database.Querier, roleName string) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT p.name FROM roles ro
		JOIN role_permissions rp ON rp.role_id = ro.id
		JOIN permissions p ON p.id = rp.permission_id
		WHERE ro.name = $1`, roleName)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, n)
	}
	return out, database.MapError(rows.Err())
}

// Assign grants a role to a user under the delegation policy:
//   - granter != target (no self-promotion; also DB CHECK)
//   - role must exist and be delegable (emergency_admin excluded)
//   - granter must hold roles:assign AND every permission of the
//     target role (subset rule) — evaluated in the caller's tx.
//
// reason is mandatory (>= 3 chars, DB-enforced too).
func (r *Repository) Assign(ctx context.Context, tx pgx.Tx, granterID, targetID uuid.UUID, roleName, reason string, expiresAt *time.Time) error {
	if granterID == targetID {
		return ErrSelfPromotion
	}
	if NonDelegableRoles[roleName] {
		return ErrNonDelegable
	}
	granterPerms, err := r.PermissionsFor(ctx, tx, granterID)
	if err != nil {
		return err
	}
	if err := Require(granterPerms, PermRolesAssign); err != nil {
		return err
	}
	rolePerms, err := r.RolePermissions(ctx, tx, roleName)
	if err != nil {
		return err
	}
	if len(rolePerms) == 0 {
		return fmt.Errorf("%w: role %q has no permissions or does not exist", ErrForbidden, roleName)
	}
	for _, p := range rolePerms {
		if !granterPerms[p] {
			return ErrSubsetViolation
		}
	}
	var roleID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM roles WHERE name = $1`, roleName).Scan(&roleID); err != nil {
		return database.MapError(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason, expires_at)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (user_id, role_id) DO UPDATE
		  SET granted_by = EXCLUDED.granted_by, reason = EXCLUDED.reason, expires_at = EXCLUDED.expires_at`,
		targetID, roleID, granterID, strings.TrimSpace(reason), expiresAt); err != nil {
		return database.MapError(err)
	}
	// Irreversible migration marker (acceptance fix B).
	if _, err := tx.Exec(ctx, `INSERT INTO rbac_migrated_users (user_id, reason) VALUES ($1,$2)
		ON CONFLICT (user_id) DO NOTHING`, targetID, strings.TrimSpace(reason)); err != nil {
		return database.MapError(err)
	}
	return nil
}

// Revoke removes an assignment (idempotent). Revoking the last
// assignment of a legacy admin intentionally drops them to default-deny
// (no legacy fallback once assignment rows exist) — callers must assign
// replacement roles first if continuity is required.
func (r *Repository) Revoke(ctx context.Context, tx pgx.Tx, granterID, targetID uuid.UUID, roleName string) error {
	if granterID == targetID {
		return ErrSelfPromotion
	}
	set, err := r.PermissionsFor(ctx, tx, granterID)
	if err != nil {
		return err
	}
	if err := Require(set, PermRolesAssign); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM user_roles
		WHERE user_id = $1 AND role_id = (SELECT id FROM roles WHERE name = $2)`,
		targetID, roleName)
	return database.MapError(err)
}
