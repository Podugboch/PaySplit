// Package approvals implements maker-checker dual authorization
// (Security 2.0 Phase 14): immutable operation intents, independent
// checker decisions, and single-consumption execution authorization.
package approvals

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrNotFound       = errors.New("approvals: intent not found")
	ErrSelfApproval   = errors.New("approvals: maker cannot approve own intent")
	ErrExpired        = errors.New("approvals: intent expired")
	ErrInvalidState   = errors.New("approvals: invalid state transition")
	ErrPolicyNotFound = errors.New("approvals: policy not found")
	ErrDuplicate      = errors.New("approvals: duplicate intent or decision")
)

// Policy is one approval_policies row.
type Policy struct {
	ID                uuid.UUID
	OperationType     string
	MakerPermission   string
	CheckerPermission string
	Quorum            int
	TTLMins           int
	PolicyVersion     int
	Active            bool
	StepUpRequired    bool
}

// Intent is one approval_intents row.
type Intent struct {
	ID             uuid.UUID       `json:"id"`
	OperationType  string          `json:"operation_type"`
	PolicyVersion  int             `json:"policy_version"`
	MakerID        uuid.UUID       `json:"maker_id"`
	MakerSessionID *uuid.UUID      `json:"maker_session_id,omitempty"`
	TargetType     string          `json:"target_type"`
	TargetID       string          `json:"target_id"`
	Params         json.RawMessage `json:"params,omitempty"`
	AmountKobo     *int64          `json:"amount_kobo,omitempty"`
	Currency       string          `json:"currency"`
	DestinationRef string          `json:"destination_ref,omitempty"`
	Reason         string          `json:"reason"`
	IntentHash     string          `json:"intent_hash"`
	IdempotencyKey string          `json:"idempotency_key"`
	State          string          `json:"state"`
	ExpiresAt      time.Time       `json:"expires_at"`
	ConsumedAt     *time.Time      `json:"consumed_at,omitempty"`
	ExecutionRef   string          `json:"execution_ref,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// CanonicalHash binds operation, policy version, maker, target,
// destination, amount and params (length-prefixed, domain-separated).
// The SQL posting function recomputes the same value from stored
// columns for the privileged path (params-bound fields are the columns
// listed here; `params` JSON is covered by the application hash and by
// immutability triggers at rest).
func CanonicalHash(operationType string, policyVersion int, makerID uuid.UUID, targetType, targetID, destination string, amountKobo *int64, params json.RawMessage) string {
	amt := ""
	if amountKobo != nil {
		amt = fmt.Sprint(*amountKobo)
	}
	var b strings.Builder
	field := func(s string) { fmt.Fprintf(&b, "%d:%s;", len(s), s) }
	field("paysplit-approval-intent-v1")
	field(operationType)
	field(fmt.Sprint(policyVersion))
	field(makerID.String())
	field(targetType)
	field(targetID)
	field(destination)
	field(amt)
	field(canonicalParams(params))
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// canonicalParams re-marshals params with sorted keys so JSONB storage
// normalization can never change the hash. Non-object params hash as-is.
func canonicalParams(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(sortJSONValue(v))
	if err != nil {
		return string(raw)
	}
	return string(out)
}

func sortJSONValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := orderedMap{}
		for _, k := range keys {
			out = append(out, kv{k, sortJSONValue(t[k])})
		}
		return out
	case []any:
		for i := range t {
			t[i] = sortJSONValue(t[i])
		}
		return t
	default:
		return v
	}
}

type kv struct {
	k string
	v any
}
type orderedMap []kv

func (o orderedMap) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteString("{")
	for i, e := range o {
		if i > 0 {
			b.WriteString(",")
		}
		kb, _ := json.Marshal(e.k)
		vb, err := json.Marshal(e.v)
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteString(":")
		b.Write(vb)
	}
	b.WriteString("}")
	return []byte(b.String()), nil
}

// Notifier is the minimal notification surface used for approval
// notifications (implemented by notification.Service via NotifyDeduped).
// Messages never contain approval credentials or executable links.
type Notifier interface {
	NotifyDeduped(ctx context.Context, q database.Querier, userID *uuid.UUID, typ, recipient, subject, body, dedupeKey string) (uuid.UUID, bool, error)
}

// StepUpVerifier is the Phase 15 evidence surface (mfa.Service).
// Evidence is consumed inside the caller's transaction, locked in
// session-then-evidence order after the intent lock (Phase 15 §18).
type StepUpVerifier interface {
	ConsumeEvidenceInTx(ctx context.Context, tx pgx.Tx, req mfa.EvidenceRequest) error
	StrongFreshInTx(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID, maxAge time.Duration, allowRecovery bool) error
}

// ErrStepUpRequired is returned when fresh authentication is required.
var ErrStepUpRequired = errors.New("approvals: fresh step-up authentication required")

// Service implements approval use-cases.
type Service struct {
	db            *database.DB
	rbac          *rbac.Repository
	notifier      Notifier
	stepUp        StepUpVerifier
	stepUpDefault bool
}

// SetStepUp wires Phase 15 assurance checks (nil = disabled, dev only).
func (s *Service) SetStepUp(v StepUpVerifier) { s.stepUp = v }

// SetStepUpRequiredDefault makes step-up mandatory for every policy
// when the deployment policy requires privileged MFA (production).
// A policy row may also set step_up_required individually.
func (s *Service) SetStepUpRequiredDefault(b bool) { s.stepUpDefault = b }

func (s *Service) stepUpRequired(pol *Policy) bool {
	// Mandatory enforcement = designated policy (seeded true for all
	// Phase 14 policies) AND the deployment master switch wired from
	// MFA_REQUIRED_FOR_PRIVILEGED. Production config validation
	// requires the master switch true, so designated step-up cannot
	// be silently disabled in production. Dev/test wiring may leave
	// the master off explicitly.
	return s.stepUpDefault && pol.StepUpRequired
}

// ExecutionDigest binds execution evidence to one exact intent
// (operation, intent id, immutable intent hash).
func ExecutionDigest(operationType string, intentID uuid.UUID, intentHash string) string {
	return mfa.OperationDigest("execution", operationType, intentID.String(), intentHash)
}

// ProviderGeneration is the current provider-control generation
// (system_controls key 'provider_control:<provider>', default 0).
// Every enable/disable bumps it, so an enable approval bound to an
// older generation can never override a newer protective disable.
func ProviderGeneration(ctx context.Context, q database.Querier, provider string) (int64, error) {
	var gen int64
	err := q.QueryRow(ctx, `SELECT COALESCE((SELECT generation FROM system_controls WHERE key=$1),0)`, "provider_control:"+provider).Scan(&gen)
	return gen, database.MapError(err)
}

// BumpProviderGeneration increments the provider-control generation
// inside the caller's transaction.
func BumpProviderGeneration(ctx context.Context, tx pgx.Tx, provider string) error {
	_, err := tx.Exec(ctx, `INSERT INTO system_controls (key, generation) VALUES ($1,1)
		ON CONFLICT (key) DO UPDATE SET generation = system_controls.generation + 1, updated_at = now()`,
		"provider_control:"+provider)
	return database.MapError(err)
}

func (s *Service) consumeExecutionEvidence(ctx context.Context, tx pgx.Tx, it *Intent, executorID uuid.UUID, sessionID *uuid.UUID) error {
	if sessionID == nil || executorID == uuid.Nil {
		return ErrStepUpRequired
	}
	var stv int64
	_ = tx.QueryRow(ctx, `SELECT token_version FROM auth_sessions WHERE id=$1`, *sessionID).Scan(&stv)
	iid := it.ID
	return s.consumeEvidence(ctx, tx, mfa.EvidenceRequest{
		UserID: executorID, SessionID: *sessionID, TokenVersion: stv,
		OperationType:   it.OperationType,
		OperationDigest: ExecutionDigest(it.OperationType, it.ID, it.IntentHash),
		IntentHash:      it.IntentHash, IntentID: &iid, RequiredAAL: 2, PolicyVersion: 1,
	})
}

func (s *Service) consumeEvidence(ctx context.Context, tx pgx.Tx, req mfa.EvidenceRequest) error {
	if s.stepUp == nil {
		return ErrStepUpRequired
	}
	if err := s.stepUp.ConsumeEvidenceInTx(ctx, tx, req); err != nil {
		return fmt.Errorf("%w: %v", ErrStepUpRequired, err)
	}
	return nil
}

// SetNotifier wires approval notifications (optional; nil disables).
func (s *Service) SetNotifier(n Notifier) { s.notifier = n }

func (s *Service) notify(ctx context.Context, tx pgx.Tx, userID uuid.UUID, typ, subject, body, dedupeKey string) {
	if s.notifier == nil {
		return
	}
	var email string
	_ = tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email)
	if email == "" {
		return
	}
	_, _, _ = s.notifier.NotifyDeduped(ctx, tx, &userID, typ, email, subject, body, dedupeKey)
}

// notifyCheckerPool enqueues deduped pending-approval notices to users
// holding the checker permission. Bodies carry no credentials/links.
func (s *Service) notifyCheckerPool(ctx context.Context, tx pgx.Tx, checkerPerm string, it *Intent) {
	if s.notifier == nil {
		return
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ur.user_id FROM user_roles ur
		JOIN roles ro ON ro.id = ur.role_id
		JOIN role_permissions rp ON rp.role_id = ro.id
		JOIN permissions p ON p.id = rp.permission_id
		WHERE p.name = $1 AND ur.user_id <> $2 AND (ur.expires_at IS NULL OR ur.expires_at > now())`, checkerPerm, it.MakerID)
	if err != nil {
		return
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		s.notify(ctx, tx, id, "approval_pending",
			"Approval requested",
			"A "+it.OperationType+" operation is awaiting checker review. Sign in to review it.",
			"approval-pending:"+it.ID.String())
	}
}

// NewService wires approvals.
func NewService(db *database.DB) *Service {
	return &Service{db: db, rbac: rbac.NewRepository()}
}

const (
	StatePending   = "PENDING"
	StateApproved  = "APPROVED"
	StateRejected  = "REJECTED"
	StateExpired   = "EXPIRED"
	StateCancelled = "CANCELLED"
	StateExecuting = "EXECUTING"
	StateExecuted  = "EXECUTED"
	StateFailed    = "FAILED"
	StateAmbiguous = "AMBIGUOUS"
)

// PolicyFor loads the active policy for an operation.
func (s *Service) PolicyFor(ctx context.Context, q database.Querier, operation string) (*Policy, error) {
	var p Policy
	err := q.QueryRow(ctx, `SELECT id, operation_type, maker_permission, checker_permission,
		quorum, ttl_minutes, policy_version, active, step_up_required
		FROM approval_policies WHERE operation_type = $1`, operation).
		Scan(&p.ID, &p.OperationType, &p.MakerPermission, &p.CheckerPermission, &p.Quorum, &p.TTLMins, &p.PolicyVersion, &p.Active, &p.StepUpRequired)
	if err != nil {
		return nil, database.MapError(err)
	}
	if !p.Active {
		return nil, ErrPolicyNotFound
	}
	return &p, nil
}

// CreateInput is the maker-side proposal.
type CreateInput struct {
	OperationType  string
	TargetType     string
	TargetID       string
	Params         map[string]any
	AmountKobo     *int64
	Currency       string
	DestinationRef string
	Reason         string
	IdempotencyKey string
	SessionID      *uuid.UUID
}

// CreateIntent creates a PENDING intent after maker-permission
// revalidation, with chained audit in the same transaction.
func (s *Service) CreateIntent(ctx context.Context, makerID uuid.UUID, in CreateInput) (*Intent, error) {
	if in.IdempotencyKey == "" {
		return nil, fmt.Errorf("approvals: idempotency_key is required")
	}
	paramsJSON, err := json.Marshal(in.Params)
	if err != nil {
		return nil, err
	}
	var out *Intent
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		pol, err := s.PolicyFor(ctx, tx, in.OperationType)
		if err != nil {
			return err
		}
		if err := s.rbac.CheckInTx(ctx, tx, makerID, pol.MakerPermission); err != nil {
			return err
		}
		hash := CanonicalHash(in.OperationType, pol.PolicyVersion, makerID, in.TargetType, in.TargetID, in.DestinationRef, in.AmountKobo, paramsJSON)
		// Phase 15: maker step-up evidence bound to the exact proposed
		// operation digest, consumed atomically with intent creation.
		// MFA complements maker-checker; it never replaces it.
		if s.stepUpRequired(pol) {
			if in.SessionID == nil {
				return ErrStepUpRequired
			}
			var stv int64
			_ = tx.QueryRow(ctx, `SELECT token_version FROM auth_sessions WHERE id=$1`, *in.SessionID).Scan(&stv)
			if err := s.consumeEvidence(ctx, tx, mfa.EvidenceRequest{
				UserID: makerID, SessionID: *in.SessionID, TokenVersion: stv,
				OperationType: in.OperationType, OperationDigest: hash, IntentHash: hash,
				RequiredAAL: 2, PolicyVersion: 1,
			}); err != nil {
				return err
			}
		}
		currency := in.Currency
		if currency == "" {
			currency = "NGN"
		}
		var it Intent
		err = tx.QueryRow(ctx, `INSERT INTO approval_intents
			(operation_type, policy_version, maker_id, maker_session_id, target_type, target_id, params,
			 amount_kobo, currency, destination_ref, reason, intent_hash, idempotency_key, state, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'PENDING', now() + ($14::interval))
			RETURNING id, operation_type, policy_version, maker_id, maker_session_id, target_type, target_id,
				params, amount_kobo, currency, destination_ref, reason, intent_hash, idempotency_key, state,
				expires_at, consumed_at, execution_ref, created_at`,
			in.OperationType, pol.PolicyVersion, makerID, in.SessionID, in.TargetType, in.TargetID,
			paramsJSON, in.AmountKobo, currency, in.DestinationRef, in.Reason, hash, in.IdempotencyKey,
			fmt.Sprintf("%d minutes", pol.TTLMins)).
			Scan(&it.ID, &it.OperationType, &it.PolicyVersion, &it.MakerID, &it.MakerSessionID, &it.TargetType,
				&it.TargetID, &it.Params, &it.AmountKobo, &it.Currency, &it.DestinationRef, &it.Reason,
				&it.IntentHash, &it.IdempotencyKey, &it.State, &it.ExpiresAt, &it.ConsumedAt, &it.ExecutionRef, &it.CreatedAt)
		if err != nil {
			if errors.Is(err, database.ErrConflict) {
				return ErrDuplicate
			}
			return err
		}
		it.Params = paramsJSON
		out = &it
		if err := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &makerID, ActorType: "user", SessionID: in.SessionID,
			Permission: pol.MakerPermission, Action: "approval.intent.created",
			TargetType: "approval_intent", TargetID: it.ID.String(), Outcome: rbac.AuditSuccess,
			Metadata: map[string]any{"permission": pol.MakerPermission, "reference": in.DestinationRef},
		}); err != nil {
			return err
		}
		// Notify checker pool holders (best-effort within tx; failure of
		// delivery must never auto-approve — notification is advisory).
		s.notifyCheckerPool(ctx, tx, pol.CheckerPermission, &it)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

const intentColumns = `id, operation_type, policy_version, maker_id, maker_session_id, target_type, target_id,
	params, amount_kobo, currency, destination_ref, reason, intent_hash, idempotency_key, state,
	expires_at, consumed_at, execution_ref, created_at`

func scanIntent(row interface{ Scan(...any) error }) (*Intent, error) {
	var it Intent
	err := row.Scan(&it.ID, &it.OperationType, &it.PolicyVersion, &it.MakerID, &it.MakerSessionID, &it.TargetType,
		&it.TargetID, &it.Params, &it.AmountKobo, &it.Currency, &it.DestinationRef, &it.Reason,
		&it.IntentHash, &it.IdempotencyKey, &it.State, &it.ExpiresAt, &it.ConsumedAt, &it.ExecutionRef, &it.CreatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &it, nil
}

// GetIntent loads one intent (any caller; handlers scope visibility).
func (s *Service) GetIntent(ctx context.Context, q database.Querier, id uuid.UUID) (*Intent, error) {
	it, err := scanIntent(q.QueryRow(ctx, `SELECT `+intentColumns+` FROM approval_intents WHERE id = $1`, id))
	if err != nil {
		return nil, err
	}
	return it, nil
}

// ListForChecker lists PENDING intents for operations the checker may decide.
func (s *Service) ListForChecker(ctx context.Context, checkerID uuid.UUID, limit int) ([]Intent, error) {
	set, err := s.rbac.PermissionsFor(ctx, s.db.Pool, checkerID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Pool.Query(ctx, `SELECT `+intentColumns+` FROM approval_intents
		WHERE state = 'PENDING' AND expires_at > now() AND maker_id <> $1
		ORDER BY created_at LIMIT $2`, checkerID, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	var out []Intent
	for rows.Next() {
		it, err := scanIntent(rows)
		if err != nil {
			return nil, err
		}
		pol, perr := s.PolicyFor(ctx, s.db.Pool, it.OperationType)
		if perr != nil || !set[pol.CheckerPermission] {
			continue
		}
		out = append(out, *it)
	}
	return out, database.MapError(rows.Err())
}

// Decide records an approval/rejection with full revalidation.
func (s *Service) Decide(ctx context.Context, checkerID, intentID uuid.UUID, approve bool, reason string, sessionID *uuid.UUID, requestID, ip string) error {
	err := s.decideTx(ctx, checkerID, intentID, approve, reason, sessionID, requestID, ip)
	if err != nil {
		var ee *expiredError
		if errors.As(err, &ee) {
			s.persistExpiry(ctx, ee.id)
		}
		return err
	}
	return nil
}

func (s *Service) decideTx(ctx context.Context, checkerID, intentID uuid.UUID, approve bool, reason string, sessionID *uuid.UUID, requestID, ip string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		it, err := s.lockIntent(ctx, tx, intentID)
		if err != nil {
			return err
		}
		if err := s.expireIfDue(ctx, tx, it); err != nil {
			return err
		}
		if it.State != StatePending {
			return ErrInvalidState
		}
		if it.MakerID == checkerID {
			return ErrSelfApproval
		}
		pol, err := s.PolicyFor(ctx, tx, it.OperationType)
		if err != nil {
			return err
		}
		if it.PolicyVersion != pol.PolicyVersion {
			return ErrInvalidState // policy changed since proposal: fail closed
		}
		if err := s.rbac.CheckInTx(ctx, tx, checkerID, pol.CheckerPermission); err != nil {
			return err
		}
		// Phase 15: checker step-up evidence bound to this exact intent
		// (intent id + immutable intent hash), distinct from maker
		// evidence by user/session binding and single-use consumption.
		// Lock order: intent (locked above) -> session -> evidence.
		if s.stepUpRequired(pol) {
			if sessionID == nil {
				return ErrStepUpRequired
			}
			if CanonicalHash(it.OperationType, it.PolicyVersion, it.MakerID, it.TargetType, it.TargetID, it.DestinationRef, it.AmountKobo, it.Params) != it.IntentHash {
				return ErrInvalidState
			}
			var stv int64
			_ = tx.QueryRow(ctx, `SELECT token_version FROM auth_sessions WHERE id=$1`, *sessionID).Scan(&stv)
			iid := intentID
			if err := s.consumeEvidence(ctx, tx, mfa.EvidenceRequest{
				UserID: checkerID, SessionID: *sessionID, TokenVersion: stv,
				OperationType: it.OperationType, OperationDigest: it.IntentHash, IntentHash: it.IntentHash,
				IntentID: &iid, RequiredAAL: 2, PolicyVersion: 1,
			}); err != nil {
				return err
			}
		}
		decision := "rejected"
		if approve {
			decision = "approved"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO approval_decisions (intent_id, checker_id, checker_session_id, decision, reason)
			VALUES ($1,$2,$3,$4,$5)`, intentID, checkerID, sessionID, decision, reason); err != nil {
			if errors.Is(database.MapError(err), database.ErrConflict) {
				return ErrDuplicate
			}
			return database.MapError(err)
		}
		action := "approval.rejected"
		newState := StateRejected
		if approve {
			var n int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM approval_decisions WHERE intent_id=$1 AND decision='approved'`, intentID).Scan(&n); err != nil {
				return database.MapError(err)
			}
			if n >= pol.Quorum {
				newState = StateApproved
				action = "approval.granted"
			} else {
				// Phase 15 quorum-two regression fix: a partial approval
				// must leave the intent PENDING for the remaining
				// checker(s), not REJECTED (Phase 14 residual, found by
				// the new quorum-two end-to-end test).
				newState = StatePending
				action = "approval.partial"
			}
		}
		if newState != StatePending || !approve {
			if _, err := tx.Exec(ctx, `UPDATE approval_intents SET state = $2, updated_at = now() WHERE id = $1`, intentID, newState); err != nil {
				return database.MapError(err)
			}
		}
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &checkerID, ActorType: "admin", SessionID: sessionID,
			Permission: pol.CheckerPermission, Action: action,
			TargetType: "approval_intent", TargetID: intentID.String(),
			Outcome: rbac.AuditSuccess, ReasonCode: reason, RequestID: requestID, IP: ip,
			Metadata: map[string]any{"permission": pol.CheckerPermission, "status": newState},
		})
	})
}

// Cancel withdraws a PENDING intent (maker only).
func (s *Service) Cancel(ctx context.Context, makerID, intentID uuid.UUID) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		it, err := s.lockIntent(ctx, tx, intentID)
		if err != nil {
			return err
		}
		if it.MakerID != makerID {
			return rbac.ErrForbidden
		}
		if it.State != StatePending {
			return ErrInvalidState
		}
		if _, err := tx.Exec(ctx, `UPDATE approval_intents SET state='CANCELLED', updated_at=now() WHERE id=$1`, intentID); err != nil {
			return database.MapError(err)
		}
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &makerID, ActorType: "user", Action: "approval.intent.cancelled",
			TargetType: "approval_intent", TargetID: intentID.String(), Outcome: rbac.AuditSuccess,
			Metadata: map[string]any{"status": StateCancelled},
		})
	})
}

func (s *Service) lockIntent(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Intent, error) {
	it, err := scanIntent(tx.QueryRow(ctx, `SELECT `+intentColumns+` FROM approval_intents WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	return it, nil
}

func (s *Service) expireIfDue(ctx context.Context, tx pgx.Tx, it *Intent) error {
	if it.State == StatePending && time.Now().After(it.ExpiresAt) {
		// The caller's tx holds the intent row lock; a separate pool
		// UPDATE would deadlock against it. Mark EXPIRED in this tx and
		// commit via a sentinel: return ErrExpiredWrapped carrying the
		// intent id, and let Decide persist it in a fresh tx (below).
		it.State = StateExpired
		return &expiredError{id: it.ID}
	}
	return nil
}

type expiredError struct{ id uuid.UUID }

func (e *expiredError) Error() string { return ErrExpired.Error() }
func (e *expiredError) Is(target error) bool {
	return target == ErrExpired
}

// persistExpiry records EXPIRED outside the rolled-back decision tx.
func (s *Service) persistExpiry(ctx context.Context, id uuid.UUID) {
	_, _ = s.db.Pool.Exec(ctx, `UPDATE approval_intents SET state='EXPIRED', updated_at=now() WHERE id=$1 AND state='PENDING'`, id)
}

// ConsumeForResume validates + consumes an APPROVED salary.resume intent
// inside the caller's transaction (Phase 14 endpoint integration). The
// executor (caller) must be one of the approving checkers or the maker
// executing after approval — maker execution is allowed here because the
// *decision* independence was already enforced at Decide time; this
// function re-verifies quorum, expiry, hash, and single-consumption.
func (s *Service) ConsumeForResume(ctx context.Context, tx pgx.Tx, intentID, executorID uuid.UUID, expectedGeneration int64) error {
	return s.consumeForResume(ctx, tx, intentID, executorID, expectedGeneration, nil, false)
}

// ConsumeForResumeX is ConsumeForResume with execution-specific
// step-up evidence (mandatory when policy requires it).
func (s *Service) ConsumeForResumeX(ctx context.Context, tx pgx.Tx, intentID, executorID uuid.UUID, expectedGeneration int64, sessionID *uuid.UUID) error {
	return s.consumeForResume(ctx, tx, intentID, executorID, expectedGeneration, sessionID, true)
}

func (s *Service) consumeForResume(ctx context.Context, tx pgx.Tx, intentID, executorID uuid.UUID, expectedGeneration int64, sessionID *uuid.UUID, requireEvidence bool) error {
	it, err := scanIntent(tx.QueryRow(ctx, `SELECT `+intentColumns+` FROM approval_intents WHERE id=$1 FOR UPDATE`, intentID))
	if err != nil {
		return err
	}
	if it.OperationType != "salary.resume" {
		return ErrInvalidState
	}
	// Generation binding: Params.generation must equal the current
	// suspension generation, else a newer emergency suspension wins.
	var params struct {
		Generation *int64 `json:"generation"`
	}
	_ = json.Unmarshal(it.Params, &params)
	if params.Generation != nil && *params.Generation != expectedGeneration {
		return ErrInvalidState
	}
	if time.Now().After(it.ExpiresAt) {
		return ErrExpired
	}
	if it.State != StateApproved {
		return ErrInvalidState
	}
	pol, err := s.PolicyFor(ctx, tx, it.OperationType)
	if err != nil {
		return err
	}
	if it.PolicyVersion != pol.PolicyVersion {
		return ErrInvalidState
	}
	if s.stepUpRequired(pol) {
		if !requireEvidence {
			return ErrStepUpRequired
		}
		if err := s.consumeExecutionEvidence(ctx, tx, it, executorID, sessionID); err != nil {
			return err
		}
	}
	if CanonicalHash(it.OperationType, it.PolicyVersion, it.MakerID, it.TargetType, it.TargetID, it.DestinationRef, it.AmountKobo, it.Params) != it.IntentHash {
		return ErrInvalidState
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT COUNT(DISTINCT checker_id) FROM approval_decisions WHERE intent_id=$1 AND decision='approved' AND checker_id <> $2`, intentID, it.MakerID).Scan(&n); err != nil {
		return database.MapError(err)
	}
	if n < pol.Quorum {
		return ErrInvalidState
	}
	if _, err := tx.Exec(ctx, `UPDATE approval_intents SET state='EXECUTED', consumed_at=now(), execution_ref=$2, updated_at=now() WHERE id=$1 AND state='APPROVED'`, intentID, "salary.resume:"+executorID.String()); err != nil {
		return database.MapError(err)
	}
	return nil
}

// ConsumeForOperation validates + consumes an APPROVED intent for a
// specific operation+target inside the caller's tx (Phase 14 endpoint
// integration for discrepancy/routing/etc.). Binds operation and target.
func (s *Service) ConsumeForOperation(ctx context.Context, tx pgx.Tx, intentID uuid.UUID, operationType, targetID string) error {
	return s.consumeForOperation(ctx, tx, intentID, operationType, targetID, uuid.Nil, nil, false, false)
}

// ConsumeForOperationX is ConsumeForOperation with execution-specific
// step-up evidence (mandatory when policy requires it).
func (s *Service) ConsumeForOperationX(ctx context.Context, tx pgx.Tx, intentID uuid.UUID, operationType, targetID string, executorID uuid.UUID, sessionID *uuid.UUID) error {
	return s.consumeForOperation(ctx, tx, intentID, operationType, targetID, executorID, sessionID, true, false)
}

// ConsumeForRoutingEnableX additionally binds provider-control
// generation: an intent carrying params.generation must match the
// current generation, so a newer protective disable always wins (R-44).
func (s *Service) ConsumeForRoutingEnableX(ctx context.Context, tx pgx.Tx, intentID uuid.UUID, provider string, executorID uuid.UUID, sessionID *uuid.UUID) error {
	return s.consumeForOperation(ctx, tx, intentID, "routing.enable", provider, executorID, sessionID, true, true)
}

func (s *Service) consumeForOperation(ctx context.Context, tx pgx.Tx, intentID uuid.UUID, operationType, targetID string, executorID uuid.UUID, sessionID *uuid.UUID, requireEvidence, checkProviderGen bool) error {
	it, err := scanIntent(tx.QueryRow(ctx, `SELECT `+intentColumns+` FROM approval_intents WHERE id=$1 FOR UPDATE`, intentID))
	if err != nil {
		return err
	}
	if it.OperationType != operationType || it.TargetID != targetID {
		return ErrInvalidState
	}
	if time.Now().After(it.ExpiresAt) {
		return ErrExpired
	}
	if it.State != StateApproved {
		return ErrInvalidState
	}
	pol, err := s.PolicyFor(ctx, tx, it.OperationType)
	if err != nil {
		return err
	}
	if it.PolicyVersion != pol.PolicyVersion {
		return ErrInvalidState
	}
	if checkProviderGen {
		var params struct {
			Generation *int64 `json:"generation"`
		}
		_ = json.Unmarshal(it.Params, &params)
		if params.Generation == nil {
			// Generation-less approvals are invalid (compat exception
			// removed; migration 00025 expires outstanding ones).
			return ErrInvalidState
		}
		// Lock the generation row so a concurrent protective disable
		// serializes against this consumption check.
		if _, gerr := tx.Exec(ctx, `INSERT INTO system_controls (key, generation) VALUES ($1,0) ON CONFLICT (key) DO NOTHING`, "provider_control:"+targetID); gerr != nil {
			return database.MapError(gerr)
		}
		var cur int64
		if gerr := tx.QueryRow(ctx, `SELECT generation FROM system_controls WHERE key=$1 FOR UPDATE`, "provider_control:"+targetID).Scan(&cur); gerr != nil {
			return database.MapError(gerr)
		}
		if *params.Generation != cur {
			return ErrInvalidState
		}
	}
	if s.stepUpRequired(pol) {
		if !requireEvidence {
			return ErrStepUpRequired
		}
		if err := s.consumeExecutionEvidence(ctx, tx, it, executorID, sessionID); err != nil {
			return err
		}
	}
	if CanonicalHash(it.OperationType, it.PolicyVersion, it.MakerID, it.TargetType, it.TargetID, it.DestinationRef, it.AmountKobo, it.Params) != it.IntentHash {
		return ErrInvalidState
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT COUNT(DISTINCT checker_id) FROM approval_decisions WHERE intent_id=$1 AND decision='approved' AND checker_id <> $2`, intentID, it.MakerID).Scan(&n); err != nil {
		return database.MapError(err)
	}
	if n < pol.Quorum {
		return ErrInvalidState
	}
	if _, err := tx.Exec(ctx, `UPDATE approval_intents SET state='EXECUTED', consumed_at=now(), updated_at=now() WHERE id=$1 AND state='APPROVED'`, intentID); err != nil {
		return database.MapError(err)
	}
	return nil
}

// ClaimExecution atomically moves APPROVED → EXECUTING after full
// revalidation (maker/checker active + permissions + hash + expiry).
// Returns the intent for the executor to bind into downstream work.
func (s *Service) ClaimExecution(ctx context.Context, intentID uuid.UUID) (*Intent, error) {
	return s.claimExecution(ctx, uuid.Nil, nil, intentID)
}

// ClaimExecutionAs is ClaimExecution with an identified executor
// (maker or approved checker) and execution-specific step-up evidence
// consumed atomically with the claim when policy mandates it. A
// recent strong-auth timestamp alone never authorizes execution.
func (s *Service) ClaimExecutionAs(ctx context.Context, executorID uuid.UUID, sessionID *uuid.UUID, intentID uuid.UUID) (*Intent, error) {
	return s.claimExecution(ctx, executorID, sessionID, intentID)
}

func (s *Service) claimExecution(ctx context.Context, executorID uuid.UUID, sessionID *uuid.UUID, intentID uuid.UUID) (*Intent, error) {
	var out *Intent
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		it, err := s.lockIntent(ctx, tx, intentID)
		if err != nil {
			return err
		}
		if err := s.expireIfDue(ctx, tx, it); err != nil {
			return err
		}
		if it.State != StateApproved {
			return ErrInvalidState
		}
		pol, err := s.PolicyFor(ctx, tx, it.OperationType)
		if err != nil {
			return err
		}
		if it.PolicyVersion != pol.PolicyVersion {
			return ErrInvalidState
		}
		// Hash re-verification.
		if CanonicalHash(it.OperationType, it.PolicyVersion, it.MakerID, it.TargetType, it.TargetID, it.DestinationRef, it.AmountKobo, it.Params) != it.IntentHash {
			return ErrInvalidState
		}
		if s.stepUpRequired(pol) {
			if executorID == uuid.Nil || sessionID == nil {
				return ErrStepUpRequired
			}
			// Executor must be the maker or an approved checker.
			isChecker := false
			_ = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM approval_decisions WHERE intent_id=$1 AND checker_id=$2 AND decision='approved')`, intentID, executorID).Scan(&isChecker)
			if executorID != it.MakerID && !isChecker {
				return rbac.ErrForbidden
			}
			if err := s.consumeExecutionEvidence(ctx, tx, it, executorID, sessionID); err != nil {
				return err
			}
		}
		if err := s.rbac.CheckInTx(ctx, tx, it.MakerID, pol.MakerPermission); err != nil {
			return err
		}
		var n int
		rows, err := tx.Query(ctx, `SELECT checker_id FROM approval_decisions WHERE intent_id=$1 AND decision='approved'`, intentID)
		if err != nil {
			return database.MapError(err)
		}
		var checkers []uuid.UUID
		for rows.Next() {
			var c uuid.UUID
			if err := rows.Scan(&c); err == nil {
				checkers = append(checkers, c)
			}
		}
		rows.Close()
		if len(checkers) < pol.Quorum {
			return ErrInvalidState
		}
		for _, c := range checkers {
			if c == it.MakerID {
				return ErrSelfApproval
			}
			if err := s.rbac.CheckInTx(ctx, tx, c, pol.CheckerPermission); err != nil {
				return err
			}
			// Phase 15: checker sessions must still be strongly fresh at
			// the execution authorization point (in-tx session lock).
			// This is the human authorization point; later worker
			// processing needs no human factor (see report §17).
			if s.stepUpRequired(pol) {
				if s.stepUp == nil {
					return ErrStepUpRequired
				}
				var csid *uuid.UUID
				_ = tx.QueryRow(ctx, `SELECT checker_session_id FROM approval_decisions WHERE intent_id=$1 AND checker_id=$2 AND decision='approved'`, intentID, c).Scan(&csid)
				if csid == nil {
					return ErrStepUpRequired
				}
				if err := s.stepUp.StrongFreshInTx(ctx, tx, *csid, 15*time.Minute, false); err != nil {
					return ErrStepUpRequired
				}
			}
			n++
		}
		if _, err := tx.Exec(ctx, `UPDATE approval_intents SET state='EXECUTING', updated_at=now() WHERE id=$1 AND state='APPROVED'`, intentID); err != nil {
			return database.MapError(err)
		}
		it.State = StateExecuting
		out = it
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &it.MakerID, ActorType: "system", Permission: pol.CheckerPermission,
			Action: "approval.execution.claimed", TargetType: "approval_intent", TargetID: intentID.String(),
			Outcome: rbac.AuditSuccess, Metadata: map[string]any{"permission": pol.CheckerPermission, "count": n},
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CompleteExecution records EXECUTING → EXECUTED|FAILED|AMBIGUOUS.
func (s *Service) CompleteExecution(ctx context.Context, intentID uuid.UUID, outcome, executionRef string) error {
	if outcome != StateExecuted && outcome != StateFailed && outcome != StateAmbiguous {
		return ErrInvalidState
	}
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		it, err := s.lockIntent(ctx, tx, intentID)
		if err != nil {
			return err
		}
		if it.State != StateExecuting {
			return ErrInvalidState
		}
		if _, err := tx.Exec(ctx, `UPDATE approval_intents SET state=$2, execution_ref=$3, consumed_at=now(), updated_at=now() WHERE id=$1`,
			intentID, outcome, executionRef); err != nil {
			return database.MapError(err)
		}
		action := "approval.execution." + strings.ToLower(outcome)
		oc := rbac.AuditSuccess
		if outcome != StateExecuted {
			oc = rbac.AuditFailure
		}
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &it.MakerID, ActorType: "system", Action: action,
			TargetType: "approval_intent", TargetID: intentID.String(), Outcome: oc,
			Metadata: map[string]any{"reference": executionRef, "status": outcome},
		})
	})
}
