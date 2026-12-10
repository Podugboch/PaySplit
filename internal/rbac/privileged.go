package rbac

import (
	"context"
	"net/http"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PrivilegedTx runs fn inside a transaction that first revalidates the
// caller's permission against durable DB state (tx-bound authorization,
// Phase 13 acceptance §F) and appends a chained audit event in the same
// transaction. If fn or the audit append fails, everything rolls back.
func PrivilegedTx(ctx context.Context, db *database.DB, repo *Repository, userID uuid.UUID, permission, action, targetType, targetID, requestID, ip string, metadata map[string]any, fn func(tx pgx.Tx) error) error {
	return db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := repo.CheckInTx(ctx, tx, userID, permission); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		var sid *uuid.UUID
		if p, ok := middleware.PrincipalFrom(ctx); ok && p.SessionID != uuid.Nil {
			s := p.SessionID
			sid = &s
		}
		md := map[string]any{"permission": permission}
		for k, v := range metadata {
			md[k] = v
		}
		return AppendAudit(ctx, tx, AuditEvent{
			ActorID: &userID, ActorType: "admin", SessionID: sid,
			Permission: permission, Action: action, TargetType: targetType, TargetID: targetID,
			Outcome: AuditSuccess, ReasonCode: "operator", RequestID: requestID, IP: ip,
			Metadata: md,
		})
	})
}

// HTTPError maps privileged-tx errors without leaking internals.
func HTTPError(w http.ResponseWriter, err error) {
	if err == ErrForbidden {
		writeForbidden(w)
		return
	}
	writeInternal(w)
}

// small indirection to keep handler files tidy
var writeForbidden = func(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"You do not have permission to perform this action."}}`))
}

var writeInternal = func(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(`{"error":{"code":"internal_error","message":"An unexpected error occurred."}}`))
}
