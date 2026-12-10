// Package opsalerts provides durable operational alerting (Phase 7):
// deduplicated alerts persisted in PostgreSQL, an evaluator that derives
// alerts from operational conditions, optional webhook dispatch for new
// alerts, and admin HTTP endpoints. Alerts never contain secrets or
// identity/financial payloads — only kinds, entities, counts and messages
// composed by the evaluator.
package opsalerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Alert is one operational_alerts row.
type Alert struct {
	ID              uuid.UUID  `json:"id"`
	Kind            string     `json:"kind"`
	Severity        string     `json:"severity"`
	Entity          string     `json:"entity"`
	Message         string     `json:"message"`
	Status          string     `json:"status"`
	OccurrenceCount int64      `json:"occurrence_count"`
	FirstSeenAt     time.Time  `json:"first_seen_at"`
	LastSeenAt      time.Time  `json:"last_seen_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy      string     `json:"resolved_by,omitempty"`
}

// Store persists and dispatches operational alerts.
type Store struct {
	pool       *pgxpool.Pool
	webhookURL string
	httpClient *http.Client
	log        *slog.Logger
}

// New builds a store. webhookURL may be empty (log-only dispatch).
func New(pool *pgxpool.Pool, webhookURL string, log *slog.Logger) *Store {
	if log == nil {
		log = slog.Default()
	}
	return &Store{
		pool:       pool,
		webhookURL: webhookURL,
		// Final acceptance §I: never follow redirects on the operator
		// webhook URL (a redirect could bounce alert payloads to an
		// unapproved destination); timeout bounds the dispatch.
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		log: log,
	}
}

// Record upserts the OPEN alert for (kind, entity): inserts a new alert
// (and dispatches it) or bumps occurrence_count/last_seen on the existing
// open one. Returns true when a NEW alert was created.
func (s *Store) Record(ctx context.Context, kind, severity, entity, message string) (bool, error) {
	var id uuid.UUID
	var inserted bool
	err := s.pool.QueryRow(ctx, `INSERT INTO operational_alerts (kind, severity, entity, message)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (kind, entity) WHERE status = 'open'
		DO UPDATE SET occurrence_count = operational_alerts.occurrence_count + 1,
			last_seen_at = now(), message = EXCLUDED.message, updated_at = now()
		RETURNING id, (xmax = 0)`, kind, severity, entity, message).Scan(&id, &inserted)
	if err != nil {
		return false, err
	}
	if inserted {
		s.log.Error("operational_alert_fired", "kind", kind, "severity", severity, "entity", entity, "message", message, "alert_id", id.String())
		s.dispatch(ctx, kind, severity, entity, message, id)
	} else {
		s.log.Warn("operational_alert_repeated", "kind", kind, "entity", entity, "alert_id", id.String())
	}
	return inserted, nil
}

func (s *Store) dispatch(ctx context.Context, kind, severity, entity, message string, id uuid.UUID) {
	if s.webhookURL == "" {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"alert_id": id.String(), "kind": kind, "severity": severity,
		"entity": entity, "message": message, "fired_at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.webhookURL, bytes.NewReader(payload))
	if err != nil {
		s.log.Error("ops_alert_dispatch_failed", "error", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		s.log.Error("ops_alert_dispatch_failed", "kind", kind, "error", err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		s.log.Error("ops_alert_dispatch_failed", "kind", kind, "status", resp.StatusCode)
	}
}

// ResolveByKindEntity resolves the open alert for a scope (evaluator
// clearing a condition, or deduplication cleanup). No-op when none open.
func (s *Store) ResolveByKindEntity(ctx context.Context, kind, entity, actor string) error {
	_, err := s.pool.Exec(ctx, `UPDATE operational_alerts
		SET status='resolved', resolved_at=now(), resolved_by=$3, updated_at=now()
		WHERE kind=$1 AND entity=$2 AND status='open'`, kind, entity, actor)
	return err
}

// dbPool exposes the pool for PrivilegedTx wiring (Phase 13).
func (s *Store) db() *database.DB { return database.WrapPool(s.pool) }

// ResolveTx marks one alert resolved inside tx (admin action).
func (s *Store) ResolveTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, actor string) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE operational_alerts
		SET status='resolved', resolved_at=now(), resolved_by=$2, updated_at=now()
		WHERE id=$1 AND status='open'`, id, actor)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// Resolve marks one alert resolved by id (admin action).
func (s *Store) Resolve(ctx context.Context, id uuid.UUID, actor string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE operational_alerts
		SET status='resolved', resolved_at=now(), resolved_by=$2, updated_at=now()
		WHERE id=$1 AND status='open'`, id, actor)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

const alertColumns = `id, kind, severity, entity, message, status, occurrence_count,
	first_seen_at, last_seen_at, resolved_at, resolved_by`

func scanAlert(row interface{ Scan(...any) error }) (*Alert, error) {
	var a Alert
	if err := row.Scan(&a.ID, &a.Kind, &a.Severity, &a.Entity, &a.Message, &a.Status,
		&a.OccurrenceCount, &a.FirstSeenAt, &a.LastSeenAt, &a.ResolvedAt, &a.ResolvedBy); err != nil {
		return nil, err
	}
	return &a, nil
}

// List returns alerts filtered by status (empty = all), newest first.
func (s *Store) List(ctx context.Context, status string, limit int) ([]*Alert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + alertColumns + ` FROM operational_alerts`
	var args []any
	if status != "" {
		q += ` WHERE status = $1`
		args = append(args, status)
	}
	q += fmt.Sprintf(` ORDER BY last_seen_at DESC LIMIT %d`, limit)
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OpenCounts returns open alert counts (total, critical) for health views.
func (s *Store) OpenCounts(ctx context.Context) (total, critical int64, err error) {
	err = s.pool.QueryRow(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE severity='critical')
		FROM operational_alerts WHERE status='open'`).Scan(&total, &critical)
	return total, critical, err
}

var _ = pgx.ErrNoRows
