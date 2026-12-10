// Package audit records security-relevant actions in an append-only table.
package audit

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/google/uuid"
)

// Entry is one audit record.
type Entry struct {
	ActorID   *uuid.UUID
	ActorType string
	Action    string
	Entity    string
	EntityID  string
	Metadata  map[string]any
	IP        string
	UserAgent string
}

// Record persists an audit entry. Failures are returned but should not break
// the business operation; callers log them.
func Record(ctx context.Context, q database.Querier, e Entry) error {
	if e.ActorType == "" {
		e.ActorType = "user"
	}
	if e.Metadata == nil {
		e.Metadata = map[string]any{}
	}
	_, err := q.Exec(ctx, `INSERT INTO audit_logs
		(actor_id, actor_type, action, entity, entity_id, metadata, ip, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, '')::inet, $8)`,
		e.ActorID, e.ActorType, e.Action, e.Entity, e.EntityID, e.Metadata, e.IP, e.UserAgent)
	return database.MapError(err)
}

// Middleware records every authenticated mutating request without capturing
// bodies (which may contain secrets).
func Middleware(db *database.DB, log *slog.Logger) func(http.Handler) http.Handler {
	return MiddlewareWithProxies(db, log, nil)
}

// MiddlewareWithProxies is Middleware with trusted-proxy CIDRs for client
// IP attribution (nil preserves RemoteAddr-only attribution).
func MiddlewareWithProxies(db *database.DB, log *slog.Logger, proxies []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(sw, r)
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				return
			}
			userID := middleware.UserID(r.Context())
			var actor *uuid.UUID
			if userID != uuid.Nil {
				actor = &userID
			}
			entity := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			entityName := ""
			if len(entity) > 1 {
				entityName = entity[1]
			}
			entry := Entry{
				ActorID: actor, Action: r.Method + " " + r.URL.Path, Entity: entityName,
				IP: middleware.ClientIPTrusted(r, proxies), UserAgent: r.UserAgent(),
				Metadata: map[string]any{"status": sw.status, "request_id": middleware.RequestIDFrom(r)},
			}
			if err := Record(r.Context(), db.Pool, entry); err != nil {
				log.Error("audit write failed", "error", err)
			}
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
