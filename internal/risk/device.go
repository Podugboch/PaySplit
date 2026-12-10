package risk

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Device is one recognized-device row (hash only; raw ids exist solely
// in the client's HttpOnly cookie). Device recognition is a weak risk
// signal, never an authentication factor.
type Device struct {
	ID            uuid.UUID  `json:"id"`
	UserID        uuid.UUID  `json:"user_id"`
	Label         string     `json:"label"`
	FirstSeenAt   time.Time  `json:"first_seen_at"`
	LastSeenAt    time.Time  `json:"last_seen_at"`
	LastSessionID *uuid.UUID `json:"last_session_id,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// EnrollDeviceTx generates a fresh server-issued device id, stores only
// its HMAC hash, and returns the raw id once (for Set-Cookie). Used at
// login/MFA-session issuance and explicit enrollment.
func (s *Service) EnrollDeviceTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, sessionID *uuid.UUID, label string) (raw string, deviceID uuid.UUID, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", uuid.Nil, err
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	err = tx.QueryRow(ctx, `INSERT INTO recognized_devices (user_id, device_hash, label, last_session_id)
		VALUES ($1,$2,$3,$4) RETURNING id`, userID, s.DeviceHash(raw), label, sessionID).Scan(&deviceID)
	if err != nil {
		return "", uuid.Nil, database.MapError(err)
	}
	if aerr := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
		ActorID: &userID, ActorType: "user", SessionID: sessionID,
		Action: "risk.device_enrolled", TargetType: "recognized_device", TargetID: deviceID.String(),
		Outcome:  rbac.AuditSuccess,
		Metadata: map[string]any{"device_state": "recognized"},
	}); aerr != nil {
		return "", uuid.Nil, aerr
	}
	return raw, deviceID, nil
}

// EnrollDevice is EnrollDeviceTx in its own transaction.
func (s *Service) EnrollDevice(ctx context.Context, userID uuid.UUID, sessionID *uuid.UUID, label string) (string, uuid.UUID, error) {
	var raw string
	var id uuid.UUID
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		raw, id, err = s.EnrollDeviceTx(ctx, tx, userID, sessionID, label)
		return err
	})
	return raw, id, err
}

// TouchDeviceByRaw updates last-seen for a recognized, non-revoked
// device. Unknown/revoked/cross-user raw ids are silently ignored
// (signal remains unfamiliar/revoked at assessment time).
func (s *Service) TouchDeviceByRaw(ctx context.Context, userID uuid.UUID, raw string, sessionID *uuid.UUID) {
	if raw == "" || userID == uuid.Nil {
		return
	}
	_, _ = s.db.Pool.Exec(ctx, `UPDATE recognized_devices
		SET last_seen_at=now(), last_session_id=COALESCE($3,last_session_id)
		WHERE user_id=$1 AND device_hash=$2 AND revoked_at IS NULL`,
		userID, s.DeviceHash(raw), sessionID)
}

// RevokeAllDevicesTx revokes every device for a user (password reset /
// recovery). Called inside the caller's transaction.
func (s *Service) RevokeAllDevicesTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	tag, err := tx.Exec(ctx, `UPDATE recognized_devices SET revoked_at=now()
		WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() > 0 {
		if aerr := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &userID, ActorType: "user",
			Action: "risk.devices_revoked", TargetType: "user", TargetID: userID.String(),
			Outcome: rbac.AuditSuccess, ReasonCode: "revoked_all",
			Metadata: map[string]any{"count": tag.RowsAffected()},
		}); aerr != nil {
			return aerr
		}
	}
	return nil
}

const deviceColumns = `id, user_id, label, first_seen_at, last_seen_at, last_session_id, revoked_at, created_at`

func scanDevice(row interface {
	Scan(...any) error
}) (*Device, error) {
	var d Device
	err := row.Scan(&d.ID, &d.UserID, &d.Label, &d.FirstSeenAt, &d.LastSeenAt, &d.LastSessionID, &d.RevokedAt, &d.CreatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &d, nil
}

// ListDevices returns the caller's devices (newest activity first).
func (s *Service) ListDevices(ctx context.Context, q database.Querier, userID uuid.UUID) ([]Device, error) {
	rows, err := q.Query(ctx, `SELECT `+deviceColumns+` FROM recognized_devices
		WHERE user_id=$1 ORDER BY last_seen_at DESC`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, database.MapError(rows.Err())
}

// RevokeDevice revokes one of the caller's own devices.
func (s *Service) RevokeDevice(ctx context.Context, userID, deviceID uuid.UUID) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE recognized_devices SET revoked_at=now()
			WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`, deviceID, userID)
		if err != nil {
			return database.MapError(err)
		}
		if tag.RowsAffected() == 0 {
			return ErrDeviceNotFound
		}
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &userID, ActorType: "user",
			Action: "risk.device_revoked", TargetType: "recognized_device", TargetID: deviceID.String(),
			Outcome: rbac.AuditSuccess, ReasonCode: "revoked",
			Metadata: map[string]any{"device_state": "revoked"},
		})
	})
}

// Assessment is the API projection of risk_assessments.
type Assessment struct {
	ID                 uuid.UUID      `json:"id"`
	OperationType      string         `json:"operation_type"`
	OperationID        string         `json:"operation_id"`
	OperationInstance  string         `json:"operation_instance"`
	ActorID            *uuid.UUID     `json:"actor_id,omitempty"`
	SessionID          *uuid.UUID     `json:"session_id,omitempty"`
	UserID             uuid.UUID      `json:"user_id"`
	BeneficiaryID      *uuid.UUID     `json:"beneficiary_id,omitempty"`
	BeneficiaryVersion int            `json:"beneficiary_version"`
	PolicyVersion      int            `json:"policy_version"`
	PolicyMode         string         `json:"policy_mode"`
	Decision           string         `json:"decision"`
	EffectiveDecision  string         `json:"effective_decision"`
	ReasonCodes        []string       `json:"reason_codes"`
	RequiredControls   []string       `json:"required_controls"`
	ReviewStatus       string         `json:"review_status"`
	StepUpDigest       string         `json:"step_up_digest,omitempty"`
	ExpiresAt          time.Time      `json:"expires_at"`
	CreatedAt          time.Time      `json:"created_at"`
	SignalSnapshot     map[string]any `json:"signal_snapshot,omitempty"`
}

const assessmentColumns = `id, operation_type, operation_id, operation_instance, actor_id, session_id, user_id,
	beneficiary_id, beneficiary_version, policy_version, policy_mode, decision, effective_decision,
	reason_codes, required_controls, review_status, stepup_digest, expires_at, created_at, signal_snapshot`

func scanAssessment(row interface{ Scan(...any) error }) (*Assessment, error) {
	var a Assessment
	var reasons, controls []byte
	var snap []byte
	err := row.Scan(&a.ID, &a.OperationType, &a.OperationID, &a.OperationInstance, &a.ActorID, &a.SessionID, &a.UserID,
		&a.BeneficiaryID, &a.BeneficiaryVersion, &a.PolicyVersion, &a.PolicyMode, &a.Decision, &a.EffectiveDecision,
		&reasons, &controls, &a.ReviewStatus, &a.StepUpDigest, &a.ExpiresAt, &a.CreatedAt, &snap)
	if err != nil {
		return nil, database.MapError(err)
	}
	_ = decodeJSON(reasons, &a.ReasonCodes)
	_ = decodeJSON(controls, &a.RequiredControls)
	if a.ReasonCodes == nil {
		a.ReasonCodes = []string{}
	}
	if a.RequiredControls == nil {
		a.RequiredControls = []string{}
	}
	_ = decodeJSON(snap, &a.SignalSnapshot)
	return &a, nil
}

func decodeJSON(b []byte, v any) error {
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, v)
}

// GetAssessment loads one assessment (caller enforces ownership/perm).
func (s *Service) GetAssessment(ctx context.Context, q database.Querier, id uuid.UUID) (*Assessment, error) {
	return scanAssessment(q.QueryRow(ctx, `SELECT `+assessmentColumns+` FROM risk_assessments WHERE id=$1`, id))
}

// ListAssessmentsForUser returns the caller's recent assessments.
func (s *Service) ListAssessmentsForUser(ctx context.Context, q database.Querier, userID uuid.UUID, limit int) ([]Assessment, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := q.Query(ctx, `SELECT `+assessmentColumns+` FROM risk_assessments
		WHERE user_id=$1 ORDER BY created_at DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := []Assessment{}
	for rows.Next() {
		a, err := scanAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, database.MapError(rows.Err())
}

// ReviewQueue returns unexpired assessments awaiting independent review.
func (s *Service) ReviewQueue(ctx context.Context, q database.Querier, limit int) ([]Assessment, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := q.Query(ctx, `SELECT `+assessmentColumns+` FROM risk_assessments
		WHERE review_status='pending' AND expires_at > now()
		ORDER BY created_at ASC LIMIT $1`, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := []Assessment{}
	for rows.Next() {
		a, err := scanAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, database.MapError(rows.Err())
}

// ListPolicies returns all risk policy versions with rules.
func (s *Service) ListPolicies(ctx context.Context, q database.Querier) ([]Policy, error) {
	rows, err := q.Query(ctx, `SELECT id, version, name, mode, active, created_by, approved_by
		FROM risk_policies ORDER BY version`)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := []Policy{}
	for rows.Next() {
		var p Policy
		if err := rows.Scan(&p.ID, &p.Version, &p.Name, &p.Mode, &p.Active, &p.CreatedBy, &p.ApprovedBy); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		rrows, err := q.Query(ctx, `SELECT rule_id, scope, comparator, threshold_count, threshold_kobo,
			window_seconds, on_exceed, cooling_minutes, params FROM risk_policy_rules WHERE policy_id=$1 ORDER BY rule_id, scope`, out[i].ID)
		if err != nil {
			return nil, database.MapError(err)
		}
		for rrows.Next() {
			var r Rule
			if err := rrows.Scan(&r.RuleID, &r.Scope, &r.Comparator, &r.ThresholdCount, &r.ThresholdKobo,
				&r.WindowSeconds, &r.OnExceed, &r.CoolingMinutes, &r.Params); err != nil {
				rrows.Close()
				return nil, database.MapError(err)
			}
			out[i].Rules = append(out[i].Rules, r)
		}
		rrows.Close()
	}
	return out, nil
}
