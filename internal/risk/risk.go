// Package risk implements the Phase 16 deterministic financial risk
// engine: in-transaction signal collection, hard prohibitions,
// versioned observe/enforce rules, immutable assessments, atomic
// velocity reservations, device signals, and independent review.
//
// Lock order (extends Phase 15): caller locks (intent/session/evidence,
// wallets, beneficiary) -> risk assessment/reservation rows. The engine
// always locks the beneficiary row (when bound) before reading policy
// and inserting reservations, and never calls external providers.
package risk

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Decisions.
const (
	DecisionAllow  = "ALLOW_SUBJECT_TO_POLICY"
	DecisionStepUp = "REQUIRE_STEP_UP"
	DecisionReview = "REQUIRE_INDEPENDENT_REVIEW"
	DecisionHold   = "HOLD"
	DecisionBlock  = "BLOCK"
)

// Operation types.
const (
	OpPayoutCreate      = "payout_create"
	OpPayoutRetry       = "payout_retry"
	OpSplitExecute      = "split_execute"
	OpDepositIngest     = "deposit_ingest"
	OpBeneficiaryCreate = "beneficiary_create"
	OpBeneficiaryUpdate = "beneficiary_update"
	OpSalaryConfirm     = "salary_confirm"
	OpPayoutSubmit      = "payout_submit"
)

// Known rule identifiers. Unknown rule ids in an enforce policy fail
// closed (invalid policy); in observe they are recorded as unevaluated.
var knownRules = map[string]bool{
	"velocity_user_amount": true, "velocity_user_count": true,
	"velocity_beneficiary_amount": true, "velocity_beneficiary_count": true,
	"velocity_destination_amount": true, "velocity_destination_count": true,
	"velocity_wallet_amount": true, "velocity_operation_amount": true,
	"velocity_operation_count": true, "velocity_beneficiary_create_count": true,
	"new_beneficiary_cooling": true, "destination_change_cooling": true,
	"recent_recovery_stepup": true, "large_amount_stepup": true,
	"device_unfamiliar_review": true, "deposit_daily_hold": true,
}

// Errors.
var (
	ErrBlocked              = errors.New("risk: operation blocked by hard prohibition or policy")
	ErrHold                 = errors.New("risk: operation held pending additional controls")
	ErrAssessmentNotFound   = errors.New("risk: assessment not found")
	ErrSelfReview           = errors.New("risk: self-review is not permitted")
	ErrHardProhibition      = errors.New("risk: review cannot clear a hard prohibition")
	ErrAssessmentExpired    = errors.New("risk: assessment expired")
	ErrInvalidPolicy        = errors.New("risk: invalid policy")
	ErrDeviceNotFound       = errors.New("risk: device not found")
	ErrReviewAlreadyDecided = errors.New("risk: reviewer already decided this assessment")
)

// Service is the risk engine.
type Service struct {
	db           *database.DB
	pepper       string
	approvalsSvc *approvals.Service
}

// NewService builds the engine. pepper is the server-side secret used
// to derive domain-separated HMAC keys for destination digests and
// device hashes (never stored, never logged).
func NewService(db *database.DB, pepper string) *Service {
	return &Service{db: db, pepper: pepper, approvalsSvc: approvals.NewService(db)}
}

func (s *Service) derivedKey(domain string) []byte {
	h := hmac.New(sha256.New, []byte(s.pepper))
	h.Write([]byte(domain))
	return h.Sum(nil)
}

// DestinationDigest is the domain-separated keyed digest of the
// material destination (bank_code||account_number). An unkeyed hash of
// low-entropy bank details is never used as a privacy guarantee.
func (s *Service) DestinationDigest(bankCode, accountNumber string) string {
	if s.pepper == "" {
		return ""
	}
	h := hmac.New(sha256.New, s.derivedKey("paysplit-destination-v1"))
	h.Write([]byte(strings.TrimSpace(bankCode) + "|" + strings.TrimSpace(accountNumber)))
	return hex.EncodeToString(h.Sum(nil))
}

// DeviceHash hashes a server-issued raw device identifier for storage.
func (s *Service) DeviceHash(raw string) string {
	h := hmac.New(sha256.New, s.derivedKey("paysplit-device-v1"))
	h.Write([]byte(raw))
	return hex.EncodeToString(h.Sum(nil))
}

// OpInput is one assessment request, evaluated inside the caller's tx.
type OpInput struct {
	OperationType      string
	OperationID        string
	OperationInstance  string // canonical dedupe/reservation identity
	UserID             uuid.UUID
	ActorID            *uuid.UUID // defaults to UserID
	SessionID          *uuid.UUID
	WalletID           *uuid.UUID
	BeneficiaryID      *uuid.UUID
	AmountKobo         int64
	Provider           string
	DeviceRaw          string // client-presented server-issued id; untrusted input
	RequireTier2       bool
	CheckContradictory bool
	ReserveVelocity    bool
	// SubmissionCheck marks worker pre-submission revalidation: the
	// durable authorization (assessment + reservation + consumed
	// evidence) was established at initiation; authentication-bound
	// rules (step-up/cooling) are not re-litigated, hard prohibitions
	// and velocity (excluding this operation's own reservation) are.
	SubmissionCheck bool
	ExcludeInstance string // velocity sums exclude this instance (submission)
}

// Result is the persisted assessment outcome.
type Result struct {
	AssessmentID       uuid.UUID
	Decision           string
	EffectiveDecision  string
	ReasonCodes        []string
	RequiredControls   []string
	PolicyMode         string
	PolicyVersion      int
	CanonicalDigest    string
	StepUpDigest       string
	BeneficiaryVersion int
	DestinationDigest  string
}

// Allowed reports whether execution may proceed subject to all
// pre-existing mandatory gates (an ALLOW is never an authorization).
func (r *Result) Allowed() bool { return r.EffectiveDecision == DecisionAllow }

// Policy and Rule rows.
type Policy struct {
	ID         uuid.UUID  `json:"id"`
	Version    int        `json:"version"`
	Name       string     `json:"name"`
	Mode       string     `json:"mode"`
	Active     bool       `json:"active"`
	CreatedBy  *uuid.UUID `json:"created_by,omitempty"`
	ApprovedBy *uuid.UUID `json:"approved_by,omitempty"`
	Rules      []Rule     `json:"rules,omitempty"`
}

type Rule struct {
	RuleID         string          `json:"rule_id"`
	Scope          string          `json:"scope"`
	Comparator     string          `json:"comparator"`
	ThresholdCount int64           `json:"threshold_count"`
	ThresholdKobo  int64           `json:"threshold_kobo"`
	WindowSeconds  int64           `json:"window_seconds"`
	OnExceed       string          `json:"on_exceed"`
	CoolingMinutes int64           `json:"cooling_minutes"`
	Params         json.RawMessage `json:"params,omitempty"`
}

func (r Rule) paramBool(key string, def bool) bool {
	if len(r.Params) == 0 {
		return def
	}
	var m map[string]any
	if json.Unmarshal(r.Params, &m) != nil {
		return def
	}
	if v, ok := m[key].(bool); ok {
		return v
	}
	return def
}

type policyRow struct {
	Policy
}

func precedence(d string) int {
	switch d {
	case DecisionBlock:
		return 5
	case DecisionHold:
		return 4
	case DecisionReview:
		return 3
	case DecisionStepUp:
		return 2
	default:
		return 1
	}
}

func combine(ds []string) string {
	best := DecisionAllow
	for _, d := range ds {
		if precedence(d) > precedence(best) {
			best = d
		}
	}
	return best
}

// Assess evaluates one operation inside tx, persists the immutable
// assessment + lifecycle event + protected audit, and (only in enforce
// mode on an effective ALLOW) inserts velocity reservations and
// consumes any satisfying step-up evidence atomically. Any error
// aborts the caller's transaction (fail closed).
//
// Lock order: beneficiary row FOR UPDATE (when bound) -> policy read ->
// step-up evidence row FOR UPDATE -> assessment/reservation inserts.
// Callers must already hold wallet/beneficiary locks where they took
// them, preserving the documented global order.
func (s *Service) Assess(ctx context.Context, tx pgx.Tx, in OpInput) (*Result, error) {
	if in.UserID == uuid.Nil || in.OperationType == "" || in.OperationInstance == "" {
		return nil, fmt.Errorf("risk: assessment identity incomplete")
	}
	if in.AmountKobo < 0 {
		return nil, fmt.Errorf("risk: negative amount")
	}
	actor := in.UserID
	if in.ActorID != nil {
		actor = *in.ActorID
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return nil, database.MapError(err)
	}

	// --- user facts (row locked first: global order wallet -> user -> beneficiary -> policy) ---
	var userStatus string
	var tier int
	var accountCreated time.Time
	if err := tx.QueryRow(ctx, `SELECT status, kyc_tier, created_at FROM users WHERE id=$1 FOR UPDATE`, in.UserID).
		Scan(&userStatus, &tier, &accountCreated); err != nil {
		return nil, database.MapError(err)
	}

	// --- beneficiary binding (lock + lazy digest backfill) ---
	var benVersion int
	var benDigest, benBank, benAcct string
	var benFirstSeen, benCreated time.Time
	var benChangedAt *time.Time
	benPresent := false
	if in.BeneficiaryID != nil {
		var owner uuid.UUID
		var deleted bool
		// Phase 18 acceptance F: advisory shared lock (not row locks)
		// — the worker role deliberately lacks UPDATE on beneficiaries
		// (destination integrity) and PG locking clauses require
		// UPDATE privilege. The beneficiary update path takes the
		// exclusive advisory lock for 'beneficiary:<id>'; shared here
		// serializes the version+digest read against destination
		// changes exactly as the exclusive row lock did.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('beneficiary:' || $1::text, 0))`, *in.BeneficiaryID); err != nil {
			return nil, database.MapError(err)
		}
		err := tx.QueryRow(ctx, `SELECT destination_version, destination_digest, bank_code, account_number,
			first_seen_at, created_at, destination_changed_at, user_id, deleted_at IS NOT NULL
			FROM beneficiaries WHERE id=$1`, *in.BeneficiaryID).
			Scan(&benVersion, &benDigest, &benBank, &benAcct, &benFirstSeen, &benCreated, &benChangedAt, &owner, &deleted)
		if err != nil {
			return nil, database.MapError(err)
		}
		benPresent = true
		if owner != in.UserID {
			return s.persist(ctx, tx, in, actor, now, nil, "", 0, "",
				map[string]any{"beneficiary_present": false},
				DecisionBlock, DecisionBlock,
				[]string{"ownership_violation"}, nil, nil, benVersion, benDigest)
		}
		if deleted {
			return s.persist(ctx, tx, in, actor, now, nil, "", 0, "",
				map[string]any{"beneficiary_present": false},
				DecisionBlock, DecisionBlock,
				[]string{"beneficiary_unavailable"}, nil, nil, benVersion, benDigest)
		}
		if benDigest == "" && s.pepper != "" {
			benDigest = s.DestinationDigest(benBank, benAcct)
			if _, uerr := tx.Exec(ctx, `UPDATE beneficiaries SET destination_digest=$2 WHERE id=$1`, *in.BeneficiaryID, benDigest); uerr != nil {
				return nil, database.MapError(uerr)
			}
		}
	}
	_ = benPresent

	// --- active policy ---
	var pol *Policy
	var rules []Rule
	var polErr error
	pol, rules, polErr = s.activePolicy(ctx, tx, now)
	policyInvalid := ""
	if polErr != nil {
		policyInvalid = "missing_policy"
	} else {
		if strings.HasPrefix(pol.Name, "dev-") && pol.Mode == "enforce" {
			policyInvalid = "invalid_policy"
		}
		for _, r := range rules {
			if !knownRules[r.RuleID] || r.ThresholdCount < 0 || r.ThresholdKobo < 0 || r.WindowSeconds < 0 || r.CoolingMinutes < 0 {
				policyInvalid = "invalid_policy"
			}
			switch r.OnExceed {
			case DecisionHold, DecisionBlock, DecisionStepUp, DecisionReview:
			default:
				policyInvalid = "invalid_policy"
			}
		}
	}

	// --- signals ---
	snap, sigErr := s.collectSignals(ctx, tx, in, now, accountCreated, benFirstSeen, benCreated, benChangedAt, benPresent)
	if sigErr != nil {
		return nil, sigErr
	}
	snap["beneficiary_version"] = benVersion
	snap["destination_digest"] = benDigest
	snap["kyc_tier"] = tier

	// --- hard prohibitions (always enforced, even in observe mode) ---
	var hard []string
	reasonFor := func(code string) string { return code }
	_ = reasonFor
	if userStatus != "active" {
		hard = append(hard, "account_suspended")
	}
	if in.RequireTier2 && tier < 2 {
		hard = append(hard, "ownership_tier_required")
	}
	if in.CheckContradictory {
		var contra bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM financial_discrepancies d
			WHERE ((kind='late_event_after_failover' AND entity_id=$1)
			OR (kind='webhook_payload_mismatch' AND (entity_id=$1 OR EXISTS(SELECT 1 FROM payouts pp WHERE pp.id::text=$1 AND d.reference LIKE '%'||pp.reference||'%'))))
		  AND status IN ('open','acknowledged'))`, in.OperationID).Scan(&contra); err == nil && contra {
			hard = append(hard, "contradictory_evidence")
		}
	}
	if in.Provider != "" {
		var disabled bool
		err := tx.QueryRow(ctx, `SELECT admin_disabled FROM provider_routing_status WHERE provider=$1 FOR UPDATE`, in.Provider).Scan(&disabled)
		if err == nil && disabled {
			hard = append(hard, "provider_disabled")
		}
	}
	if in.WalletID != nil && in.AmountKobo > 0 && in.OperationType != OpDepositIngest {
		var avail int64
		if err := tx.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE id=$1`, *in.WalletID).Scan(&avail); err == nil {
			if avail < in.AmountKobo {
				hard = append(hard, "insufficient_balance")
			}
		}
	}
	if policyInvalid != "" {
		hard = append(hard, policyInvalid)
	}

	// Canonical operation digest binds the *intended payment*
	// (operation type, stable operation id where one persists across
	// attempts, actor account, beneficiary + material version +
	// destination digest, amount). Per-leg split re-executions create
	// new allocation ids, so the instance id is deliberately excluded
	// for payout_create: a held leg re-attempted after step-up/review
	// is the same intended payment, while any material change
	// (beneficiary, version, destination, amount) yields a new digest
	// and invalidates stale evidence.
	// v2 canonical binding (final acceptance §A): the durable
	// OperationInstance is the stable unique identity of the intended
	// financial operation — it survives legitimate retries (worker
	// job retries, payout retry by payout id, re-execution of a held
	// leg under the client-supplied operation instance, deposit
	// re-drive by deposit id, scheduled runs by schedule id) while
	// distinguishing independent payments with identical parameters.
	// Bound alongside: actor account, source wallet, beneficiary +
	// material version + destination digest, amount, currency, and
	// risk policy version. Session binding for step-up evidence lives
	// in stepup_challenges (user+session+digest) and is verified at
	// evidence lookup/consumption, not in the canonical digest.
	walletKey := ""
	if in.WalletID != nil {
		walletKey = in.WalletID.String()
	}
	benKey := ""
	if in.BeneficiaryID != nil {
		benKey = in.BeneficiaryID.String()
	}
	canon := mfa.OperationDigest("risk-op-v2", in.OperationType, in.OperationInstance,
		in.UserID.String(), walletKey, benKey, fmt.Sprint(benVersion), benDigest,
		fmt.Sprint(in.AmountKobo), "NGN", fmt.Sprint(policyVersionOf(pol)))
	stepDigest := mfa.OperationDigest("risk-stepup-v1", canon, fmt.Sprint(policyVersionOf(pol)))

	if len(hard) > 0 {
		mode := ""
		ver := 0
		var polID *uuid.UUID
		if pol != nil {
			mode, ver, polID = pol.Mode, pol.Version, &pol.ID
		}
		return s.persist(ctx, tx, in, actor, now, polID, mode, ver, canon,
			snap, DecisionBlock, DecisionBlock, hard, nil, map[string]any{"hard_prohibitions": hard}, benVersion, benDigest)
	}

	// --- step-up evidence (checked, consumed only on enforce ALLOW) ---
	evidenceID, evidenceOK := s.findStepUpEvidence(ctx, tx, in, stepDigest, now)

	// --- rules ---
	outcomes := map[string]any{}
	var triggered []string
	var reasons []string
	var controls []string
	addControl := func(c string) {
		for _, x := range controls {
			if x == c {
				return
			}
		}
		controls = append(controls, c)
	}
	if pol != nil {
		for _, r := range rules {
			decision, code, outcome, control := s.evalRule(ctx, tx, r, in, snap, now, benDigest, evidenceOK)
			outcomes[r.RuleID] = outcome
			if decision != "" {
				triggered = append(triggered, decision)
				if code != "" {
					reasons = append(reasons, code)
				}
				if control != "" {
					addControl(control)
				}
			}
		}
	}

	// --- independent review lifecycle vs canonical digest ---
	reviewSatisfied := false
	if contains(triggered, DecisionReview) {
		satisfied, rejected, rerr := s.reviewStateForDigest(ctx, tx, canon, actor, now)
		if rerr != nil {
			return nil, rerr
		}
		if rejected {
			polID, mode, ver := polIDs(pol)
			_ = polID
			return s.persist(ctx, tx, in, actor, now, polID, mode, ver, canon, snap,
				DecisionBlock, effectiveFor(pol, DecisionBlock), append(reasons, "review_rejected"), controls, outcomes, benVersion, benDigest)
		}
		if satisfied {
			reviewSatisfied = true
			reasons = append(reasons, "review_satisfied")
			triggered = removeAll(triggered, DecisionReview)
			controls = removeAll(controls, "independent_review")
		}
	}
	_ = reviewSatisfied

	decision := combine(triggered)
	mode := ""
	ver := 0
	var polID *uuid.UUID
	if pol != nil {
		mode, ver, polID = pol.Mode, pol.Version, &pol.ID
	}
	effective := effectiveFor(pol, decision)

	// Enforce-mode ALLOW side effects: reservations + evidence consumption.
	if pol != nil && pol.Mode == "enforce" && effective == DecisionAllow && in.ReserveVelocity {
		if err := s.reserveVelocity(ctx, tx, in, pol, rules, polID, now, benDigest); err != nil {
			return nil, err
		}
		if evidenceOK && evidenceUsedBy(triggered, outcomes) {
			// Evidence was needed to clear a step-up/cooling rule.
		}
		if evidenceOK && stepUpWasRequired(rules, outcomes) {
			tag, err := tx.Exec(ctx, `UPDATE stepup_challenges SET evidence_consumed_at=now()
				WHERE id=$1 AND evidence_consumed_at IS NULL`, evidenceID)
			if err != nil {
				return nil, database.MapError(err)
			}
			if tag.RowsAffected() == 1 {
				if aerr := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
					ActorID: &actor, ActorType: "user", SessionID: in.SessionID,
					Action: "risk.stepup_consumed", TargetType: "stepup_challenge", TargetID: evidenceID.String(),
					Outcome: rbac.AuditSuccess, ReasonCode: "step_up_satisfied",
					Metadata: map[string]any{"operation_type": in.OperationType, "policy_version": ver},
				}); aerr != nil {
					return nil, aerr
				}
			}
		}
	}
	return s.persist(ctx, tx, in, actor, now, polID, mode, ver, canon, snap,
		decision, effective, reasons, controls, outcomes, benVersion, benDigest)
}

func policyVersionOf(p *Policy) int {
	if p == nil {
		return 0
	}
	return p.Version
}

func polIDs(p *Policy) (*uuid.UUID, string, int) {
	if p == nil {
		return nil, "", 0
	}
	id := p.ID
	return &id, p.Mode, p.Version
}

func effectiveFor(p *Policy, decision string) string {
	if p == nil {
		return DecisionAllow
	}
	switch p.Mode {
	case "disabled":
		return DecisionAllow
	case "observe":
		return DecisionAllow
	default: // enforce
		return decision
	}
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func removeAll(xs []string, v string) []string {
	out := xs[:0]
	for _, x := range xs {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

func evidenceUsedBy(_ []string, _ map[string]any) bool { return false }

func stepUpWasRequired(rules []Rule, outcomes map[string]any) bool {
	// Evidence counts as used when a step-up/cooling rule outcome records
	// satisfaction via evidence (see evalRule marker).
	for _, r := range rules {
		if o, ok := outcomes[r.RuleID].(map[string]any); ok {
			if v, _ := o["stepup_satisfied"].(bool); v {
				return true
			}
		}
	}
	return false
}

func (s *Service) activePolicy(ctx context.Context, q database.Querier, now time.Time) (*Policy, []Rule, error) {
	var p Policy
	var createdBy, approvedBy *uuid.UUID
	// Advisory shared lock (Phase 18 acceptance F): runtime roles
	// deliberately lack UPDATE on risk_policies (activation is
	// definer-only) and PG locking clauses require UPDATE privilege,
	// so row locks made every assessment fail under restricted roles.
	// pg_advisory_xact_lock_shared needs no table privilege; policy
	// activation serializes against it via the same advisory key in
	// tests/ops tooling, and the version read below is
	// statement-atomic.
	if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('risk_policy:active', 0))`); err != nil {
		return nil, nil, database.MapError(err)
	}
	err := q.QueryRow(ctx, `SELECT id, version, name, mode, active, created_by, approved_by
		FROM risk_policies WHERE active AND effective_from <= $1 AND (effective_to IS NULL OR effective_to > $1)`, now).
		Scan(&p.ID, &p.Version, &p.Name, &p.Mode, &p.Active, &createdBy, &approvedBy)
	if err != nil {
		return nil, nil, database.MapError(err)
	}
	p.CreatedBy, p.ApprovedBy = createdBy, approvedBy
	rows, err := q.Query(ctx, `SELECT rule_id, scope, comparator, threshold_count, threshold_kobo,
		window_seconds, on_exceed, cooling_minutes, params FROM risk_policy_rules WHERE policy_id=$1 ORDER BY rule_id, scope`, p.ID)
	if err != nil {
		return nil, nil, database.MapError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.RuleID, &r.Scope, &r.Comparator, &r.ThresholdCount, &r.ThresholdKobo,
			&r.WindowSeconds, &r.OnExceed, &r.CoolingMinutes, &r.Params); err != nil {
			return nil, nil, database.MapError(err)
		}
		p.Rules = append(p.Rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, database.MapError(err)
	}
	return &p, p.Rules, nil
}

func (s *Service) findStepUpEvidence(ctx context.Context, tx pgx.Tx, in OpInput, digest string, now time.Time) (uuid.UUID, bool) {
	if in.SessionID == nil {
		return uuid.Nil, false
	}
	// Lock order matches Phase 15 consumption: session -> challenge ->
	// factor. Session revocation / token-version change / factor
	// revocation committed before this point invalidates evidence.
	var sessionRevoked *time.Time
	var sessionTV int64
	var sessionExp time.Time
	if err := tx.QueryRow(ctx, `SELECT revoked_at, token_version, expires_at FROM auth_sessions WHERE id=$1 AND user_id=$2 FOR UPDATE`,
		*in.SessionID, in.UserID).Scan(&sessionRevoked, &sessionTV, &sessionExp); err != nil {
		return uuid.Nil, false
	}
	if sessionRevoked != nil || now.After(sessionExp) {
		return uuid.Nil, false
	}
	var id uuid.UUID
	var chalTV int64
	var strongFactor *uuid.UUID
	var strongMethod string
	err := tx.QueryRow(ctx, `SELECT id, token_version, strong_factor_id, strong_method FROM stepup_challenges
		WHERE user_id=$1 AND session_id=$2 AND operation_digest=$3
		  AND completed_at IS NOT NULL AND evidence_consumed_at IS NULL AND expires_at > $4
		ORDER BY completed_at DESC LIMIT 1 FOR UPDATE`, in.UserID, *in.SessionID, digest, now).
		Scan(&id, &chalTV, &strongFactor, &strongMethod)
	if err != nil {
		return uuid.Nil, false
	}
	if chalTV != sessionTV {
		return uuid.Nil, false
	}
	if strongFactor != nil {
		var fstatus string
		if ferr := tx.QueryRow(ctx, `SELECT status FROM user_mfa_factors WHERE id=$1 AND user_id=$2 FOR UPDATE`,
			*strongFactor, in.UserID).Scan(&fstatus); ferr != nil || fstatus != "active" {
			// Recovery-code evidence (method=recovery) has no live
			// factor row dependency once consumed at login; TOTP/
			// WebAuthn evidence requires the factor still active.
			if strongMethod != "recovery" {
				return uuid.Nil, false
			}
		}
	}
	return id, true
}

// scopeKeyFor builds the canonical velocity scope for a rule.
func scopeKeyFor(r Rule, in OpInput, benDigest string) string {
	switch r.RuleID {
	case "velocity_user_amount", "velocity_user_count":
		return "user_total:" + in.UserID.String()
	case "velocity_beneficiary_amount", "velocity_beneficiary_count":
		if in.BeneficiaryID == nil {
			return ""
		}
		return "beneficiary:" + in.BeneficiaryID.String()
	case "velocity_destination_amount", "velocity_destination_count":
		if benDigest == "" {
			return ""
		}
		return "destination:" + benDigest
	case "velocity_wallet_amount":
		if in.WalletID == nil {
			return ""
		}
		return "wallet:" + in.WalletID.String()
	case "velocity_operation_amount", "velocity_operation_count":
		return "operation:" + in.OperationType + ":" + in.UserID.String()
	case "velocity_beneficiary_create_count":
		return "beneficiary_create:" + in.UserID.String()
	}
	return ""
}

// velocitySums returns (count, sumKobo capped) over live reservations
// for a scope within the rolling window ending at now (DB time).
func velocitySums(ctx context.Context, tx pgx.Tx, scope string, userID uuid.UUID, windowSeconds int64, now time.Time, excludeInstance string, fixed bool) (int64, int64, bool) {
	if scope == "" {
		return 0, 0, false
	}
	var since time.Time
	if fixed && windowSeconds > 0 {
		// Fixed windows aligned to epoch multiples of the window.
		epoch := now.Unix()
		since = time.Unix(epoch-(epoch%windowSeconds), 0).UTC()
	} else {
		since = now.Add(-time.Duration(windowSeconds) * time.Second)
	}
	var cnt int64
	var sumNum string
	err := tx.QueryRow(ctx, `SELECT COUNT(*), COALESCE(SUM(amount_kobo::numeric),0)
		FROM velocity_reservations
		WHERE scope_key=$1 AND user_id=$2 AND state IN ('reserved','consumed') AND created_at >= $3
		  AND ($4 = '' OR operation_instance <> $4)`,
		scope, userID, since, excludeInstance).Scan(&cnt, &sumNum)
	if err != nil {
		return 0, 0, false
	}
	var sum int64
	if _, serr := fmt.Sscan(sumNum, &sum); serr != nil {
		// numeric text may exceed int64: treat as overflow-exceeded.
		return cnt, math.MaxInt64, true
	}
	return cnt, sum, true
}

func (s *Service) evalRule(ctx context.Context, tx pgx.Tx, r Rule, in OpInput, snap map[string]any, now time.Time, benDigest string, stepUpOK bool) (decision, code string, outcome map[string]any, control string) {
	outcome = map[string]any{"on_exceed": r.OnExceed}
	// Submission-time revalidation (§C): authentication-bound rules
	// (step-up, cooling) were satisfied/consumed at initiation under
	// durable authorization; they are not re-litigated by a sessionless
	// worker. Hard prohibitions, velocity (excluding own reservation),
	// and device/review compound rules still apply.
	if in.SubmissionCheck {
		switch r.RuleID {
		case "recent_recovery_stepup", "large_amount_stepup", "new_beneficiary_cooling", "destination_change_cooling":
			outcome["evaluated"] = true
			outcome["skipped_submission"] = true
			return "", "", outcome, ""
		}
	}
	switch r.RuleID {
	case "velocity_user_amount", "velocity_user_count", "velocity_beneficiary_amount",
		"velocity_beneficiary_count", "velocity_destination_amount", "velocity_destination_count",
		"velocity_wallet_amount", "velocity_operation_amount", "velocity_operation_count":
		scope := scopeKeyFor(r, in, benDigest)
		cnt, sum, ok := velocitySums(ctx, tx, scope, in.UserID, r.WindowSeconds, now, in.ExcludeInstance, r.paramBool("window_mode_fixed", false))
		outcome["scope"] = scope
		outcome["count_before"] = cnt
		outcome["amount_before_kobo"] = sum
		if !ok {
			outcome["evaluated"] = false
			return "", "", outcome, ""
		}
		outcome["evaluated"] = true
		overflow := sum > math.MaxInt64-in.AmountKobo
		exceedKobo := r.ThresholdKobo > 0 && (overflow || sum+in.AmountKobo > r.ThresholdKobo)
		exceedCount := r.ThresholdCount > 0 && cnt+1 > r.ThresholdCount
		if exceedKobo || exceedCount {
			outcome["exceeded"] = true
			return r.OnExceed, "velocity_limit", outcome, "velocity_budget"
		}
		outcome["exceeded"] = false
		return "", "", outcome, ""
	case "velocity_beneficiary_create_count":
		since := now.Add(-time.Duration(r.WindowSeconds) * time.Second)
		var cnt int64
		_ = tx.QueryRow(ctx, `SELECT COUNT(*) FROM beneficiaries WHERE user_id=$1 AND created_at >= $2 AND deleted_at IS NULL`, in.UserID, since).Scan(&cnt)
		outcome["count_before"] = cnt
		outcome["evaluated"] = true
		if r.ThresholdCount > 0 && cnt+1 > r.ThresholdCount {
			outcome["exceeded"] = true
			return r.OnExceed, "beneficiary_velocity_limit", outcome, "velocity_budget"
		}
		outcome["exceeded"] = false
		return "", "", outcome, ""
	case "new_beneficiary_cooling":
		age, _ := snap["beneficiary_age_seconds"].(int64)
		present, _ := snap["beneficiary_present"].(bool)
		outcome["age_seconds"] = age
		outcome["evaluated"] = present
		if !present || r.CoolingMinutes <= 0 {
			return "", "", outcome, ""
		}
		if age < r.CoolingMinutes*60 {
			if stepUpOK && r.paramBool("stepup_satisfies_cooling", false) {
				outcome["stepup_satisfied"] = true
				return "", "", outcome, ""
			}
			outcome["exceeded"] = true
			return r.OnExceed, "new_destination", outcome, "cooling"
		}
		return "", "", outcome, ""
	case "destination_change_cooling":
		age, has := snap["destination_changed_seconds"].(int64)
		outcome["age_seconds"] = age
		outcome["evaluated"] = has
		if !has || r.CoolingMinutes <= 0 {
			return "", "", outcome, ""
		}
		if age < r.CoolingMinutes*60 {
			if stepUpOK && r.paramBool("stepup_satisfies_cooling", false) {
				outcome["stepup_satisfied"] = true
				return "", "", outcome, ""
			}
			outcome["exceeded"] = true
			return r.OnExceed, "new_destination", outcome, "cooling"
		}
		return "", "", outcome, ""
	case "recent_recovery_stepup":
		recent := false
		for _, k := range []string{"recent_password_reset", "recent_factor_change", "recent_recovery"} {
			if v, _ := snap[k].(bool); v {
				recent = true
			}
		}
		outcome["recent_recovery"] = recent
		outcome["evaluated"] = true
		if recent {
			if stepUpOK {
				outcome["stepup_satisfied"] = true
				return "", "", outcome, ""
			}
			outcome["exceeded"] = true
			return r.OnExceed, "recent_recovery", outcome, "step_up"
		}
		return "", "", outcome, ""
	case "large_amount_stepup":
		outcome["amount_kobo"] = in.AmountKobo
		outcome["evaluated"] = r.ThresholdKobo > 0
		if r.ThresholdKobo > 0 && in.AmountKobo >= r.ThresholdKobo {
			if stepUpOK {
				outcome["stepup_satisfied"] = true
				return "", "", outcome, ""
			}
			outcome["exceeded"] = true
			return r.OnExceed, "large_amount", outcome, "step_up"
		}
		return "", "", outcome, ""
	case "device_unfamiliar_review":
		state, _ := snap["device_state"].(string)
		recent := false
		for _, k := range []string{"recent_password_reset", "recent_factor_change", "recent_recovery"} {
			if v, _ := snap[k].(bool); v {
				recent = true
			}
		}
		age, _ := snap["beneficiary_age_seconds"].(int64)
		beneficiaryNew := false
		if v, ok := snap["beneficiary_present"].(bool); ok && v && age >= 0 && age < 7*24*3600 {
			beneficiaryNew = true
		}
		outcome["device_state"] = state
		outcome["evaluated"] = true
		if state == "unfamiliar" && (recent || beneficiaryNew) {
			outcome["exceeded"] = true
			return r.OnExceed, "unfamiliar_device", outcome, "independent_review"
		}
		return "", "", outcome, ""
	case "deposit_daily_hold":
		dep24, _ := snap["deposit_amount_24h_kobo"].(int64)
		outcome["deposit_24h_kobo"] = dep24
		outcome["evaluated"] = true
		if r.ThresholdKobo > 0 && dep24+in.AmountKobo > r.ThresholdKobo && in.OperationType == OpDepositIngest {
			outcome["exceeded"] = true
			return r.OnExceed, "deposit_limit_exceeded", outcome, "distribution_hold"
		}
		return "", "", outcome, ""
	}
	outcome["evaluated"] = false
	return "", "", outcome, ""
}

func (s *Service) reserveVelocity(ctx context.Context, tx pgx.Tx, in OpInput, pol *Policy, rules []Rule, polID *uuid.UUID, now time.Time, benDigest string) error {
	// Assessment id is not yet known; reservations link via
	// operation_instance and are updated by execution linkage later.
	// Scope set is canonical (all applicable scopes), deduplicated,
	// inserted in a deterministic order to preserve lock ordering.
	scopes := []string{"user_total:" + in.UserID.String(), "operation:" + in.OperationType + ":" + in.UserID.String()}
	if in.WalletID != nil {
		scopes = append(scopes, "wallet:"+in.WalletID.String())
	}
	if in.BeneficiaryID != nil {
		scopes = append(scopes, "beneficiary:"+in.BeneficiaryID.String())
	}
	if benDigest != "" {
		scopes = append(scopes, "destination:"+benDigest)
	}
	// Expiry: longest rule window, floor 1h, cap 31d. Expired-reserved
	// sweeps to 'expired' (never auto-released for ambiguous outcomes:
	// ambiguous ops transition to consumed at submission, see report).
	ttl := time.Hour
	for _, r := range rules {
		if d := time.Duration(r.WindowSeconds) * time.Second; d > ttl {
			ttl = d
		}
	}
	if ttl > 31*24*time.Hour {
		ttl = 31 * 24 * time.Hour
	}
	expires := now.Add(ttl + time.Hour)
	for _, scope := range scopes {
		if _, err := tx.Exec(ctx, `INSERT INTO velocity_reservations
			(user_id, wallet_id, beneficiary_id, destination_digest, scope_key, operation_type, operation_id, operation_instance, amount_kobo, item_count, state, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,1,'reserved',$10)
			ON CONFLICT (operation_instance, scope_key) WHERE state IN ('reserved','consumed') DO NOTHING`,
			in.UserID, in.WalletID, in.BeneficiaryID, benDigest, scope, in.OperationType, in.OperationID, in.OperationInstance, in.AmountKobo, expires); err != nil {
			return database.MapError(err)
		}
	}
	return nil
}

// ConsumeForPayout marks creation+retry reservations consumed.
func (s *Service) ConsumeForPayout(ctx context.Context, tx pgx.Tx, payoutID, allocationID uuid.UUID) error {
	if s == nil {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE velocity_reservations SET state='consumed'
		WHERE state='reserved' AND (operation_instance=$1 OR operation_instance LIKE $2
		  OR assessment_id IN (SELECT id FROM risk_assessments WHERE execution_link=$3))`,
		"payout:"+allocationID.String(), "retry:"+payoutID.String()+":%", payoutID.String())
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() > 0 {
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorType: "system", Action: "risk.reservation_consumed",
			TargetType: "payout", TargetID: payoutID.String(),
			Outcome: rbac.AuditSuccess, ReasonCode: "consumed",
			Metadata: map[string]any{"count": tag.RowsAffected()},
		})
	}
	return nil
}

// ReleaseForPayout releases creation+retry reservations after an
// authoritative terminal failure/reversal (never ambiguous outcomes).
func (s *Service) ReleaseForPayout(ctx context.Context, tx pgx.Tx, payoutID, allocationID uuid.UUID) error {
	if s == nil {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE velocity_reservations SET state='released'
		WHERE state='reserved' AND (operation_instance=$1 OR operation_instance LIKE $2
		  OR assessment_id IN (SELECT id FROM risk_assessments WHERE execution_link=$3))`,
		"payout:"+allocationID.String(), "retry:"+payoutID.String()+":%", payoutID.String())
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() > 0 {
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorType: "system", Action: "risk.reservation_released",
			TargetType: "payout", TargetID: payoutID.String(),
			Outcome: rbac.AuditSuccess, ReasonCode: "released",
			Metadata: map[string]any{"count": tag.RowsAffected()},
		})
	}
	return nil
}

// LinkExecution records the payout execution linkage on an assessment
// (the one mutable lifecycle column; decision evidence stays immutable).
func (s *Service) LinkExecution(ctx context.Context, tx pgx.Tx, assessmentID uuid.UUID, link string) error {
	if s == nil || assessmentID == uuid.Nil {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE risk_assessments SET execution_link=$2 WHERE id=$1`, assessmentID, link)
	return database.MapError(err)
}

// ReleaseInstance releases reserved (never consumed/ambiguous) velocity
// reservations for an operation instance after an authoritative
// terminal failure or cancellation. Consumed reservations (submitted
// or completed provider outcomes) are never released here.
func (s *Service) ReleaseInstance(ctx context.Context, tx pgx.Tx, instance string) error {
	if s == nil || instance == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE velocity_reservations SET state='released'
		WHERE operation_instance=$1 AND state='reserved'`, instance)
	return database.MapError(err)
}

// ConsumeInstance marks reservations consumed (provider submission /
// completion boundary). Ambiguous outcomes keep 'consumed' funds
// reserved at the ledger layer and are never auto-released.
func (s *Service) ConsumeInstance(ctx context.Context, tx pgx.Tx, instance string) error {
	if s == nil || instance == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE velocity_reservations SET state='consumed'
		WHERE operation_instance=$1 AND state='reserved'`, instance)
	return database.MapError(err)
}

// ExpireStale sweeps reserved reservations past expiry (worker/manual).
func (s *Service) ExpireStale(ctx context.Context, tx pgx.Tx) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE velocity_reservations SET state='expired'
		WHERE state='reserved' AND expires_at <= now()`)
	if err != nil {
		return 0, database.MapError(err)
	}
	n := tag.RowsAffected()
	if n > 0 {
		// One deduplicated audit event per sweep batch (no per-row amplification).
		if aerr := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorType: "system", Action: "risk.reservations_expired",
			TargetType: "velocity_reservations", TargetID: "sweep",
			Outcome: rbac.AuditSuccess, ReasonCode: "expired",
			Metadata: map[string]any{"count": n},
		}); aerr != nil {
			return 0, aerr
		}
	}
	return n, nil
}

func (s *Service) persist(ctx context.Context, tx pgx.Tx, in OpInput, actor uuid.UUID, now time.Time, polID *uuid.UUID, mode string, ver int, canon string, snap map[string]any, decision, effective string, reasons, controls []string, outcomes map[string]any, benVersion int, benDigest string) (*Result, error) {
	if reasons == nil {
		reasons = []string{}
	}
	if controls == nil {
		controls = []string{}
	}
	if outcomes == nil {
		outcomes = map[string]any{}
	}
	snapJSON, _ := json.Marshal(snap)
	outJSON, _ := json.Marshal(outcomes)
	reasonJSON, _ := json.Marshal(reasons)
	controlJSON, _ := json.Marshal(controls)
	ttlMinutes := 15
	expires := now.Add(time.Duration(ttlMinutes) * time.Minute)
	stepDigest := ""
	if canon != "" {
		stepDigest = mfa.OperationDigest("risk-stepup-v1", canon, fmt.Sprint(ver))
	}
	var sessionID *uuid.UUID
	if in.SessionID != nil {
		sessionID = in.SessionID
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `INSERT INTO risk_assessments
		(operation_type, operation_id, operation_instance, actor_id, session_id, user_id, wallet_id,
		 beneficiary_id, beneficiary_version, destination_digest, canonical_digest, stepup_digest,
		 policy_id, policy_version, policy_mode, signal_snapshot, rule_outcomes, decision,
		 effective_decision, reason_codes, required_controls, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
		RETURNING id`,
		in.OperationType, in.OperationID, in.OperationInstance, actor, sessionID, in.UserID, in.WalletID,
		in.BeneficiaryID, benVersion, benDigest, canon, stepDigest,
		polID, ver, mode, snapJSON, outJSON, decision, effective, reasonJSON, controlJSON, expires).Scan(&id)
	if err != nil {
		return nil, database.MapError(err)
	}
	reviewStatus := "none"
	if contains(controls, "independent_review") || decision == DecisionReview {
		reviewStatus = "pending"
	}
	_ = reviewStatus
	// Link reservations created for this assessment (inserted before
	// the assessment id existed) for payout-level consume/release.
	if _, err := tx.Exec(ctx, `UPDATE velocity_reservations SET assessment_id=$2
		WHERE operation_instance=$1 AND assessment_id IS NULL`, in.OperationInstance, id); err != nil {
		return nil, database.MapError(err)
	}
	eventType := "created"
	switch effective {
	case DecisionBlock:
		eventType = "blocked"
	case DecisionHold:
		eventType = "held"
	case DecisionStepUp:
		eventType = "stepup_required"
	case DecisionReview:
		eventType = "review_required"
	default:
		eventType = "allowed"
	}
	reasonStr := ""
	if len(reasons) > 0 {
		reasonStr = reasons[0]
	}
	if _, err := tx.Exec(ctx, `INSERT INTO risk_assessment_events (assessment_id, event_type, actor_id, reason, metadata)
		VALUES ($1,$2,$3,$4,$5)`, id, eventType, actor, reasonStr, json.RawMessage(`{}`)); err != nil {
		return nil, database.MapError(err)
	}
	// Protected audit (allowlisted metadata only). Failure aborts tx.
	outcome := rbac.AuditSuccess
	if effective != DecisionAllow {
		outcome = rbac.AuditDenied
	}
	if err := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
		ActorID: &actor, ActorType: "system", SessionID: sessionID,
		Action: "risk.assessment_created", TargetType: "risk_assessment", TargetID: id.String(),
		Outcome: outcome, ReasonCode: reasonStr,
		Metadata: map[string]any{
			"decision": decision, "effective_decision": effective,
			"policy_mode": mode, "policy_version": ver, "operation_type": in.OperationType,
			"assessment_id": id.String(),
		},
	}); err != nil {
		return nil, err
	}
	// Dedicated velocity audit action (one per assessment — bounded,
	// no amplification).
	for _, rc := range reasons {
		if rc == "velocity_limit" || rc == "beneficiary_velocity_limit" {
			if err := rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
				ActorID: &actor, ActorType: "system", SessionID: sessionID,
				Action: "risk.velocity_limit_reached", TargetType: "risk_assessment", TargetID: id.String(),
				Outcome: rbac.AuditDenied, ReasonCode: rc,
				Metadata: map[string]any{"decision": decision, "assessment_id": id.String(), "count": 1},
			}); err != nil {
				return nil, err
			}
			break
		}
	}
	return &Result{
		AssessmentID: id, Decision: decision, EffectiveDecision: effective,
		ReasonCodes: reasons, RequiredControls: controls,
		PolicyMode: mode, PolicyVersion: ver,
		CanonicalDigest: canon, StepUpDigest: stepDigest, BeneficiaryVersion: benVersion, DestinationDigest: benDigest,
	}, nil
}

func (s *Service) reviewStateForDigest(ctx context.Context, tx pgx.Tx, canon string, actor uuid.UUID, now time.Time) (satisfied, rejected bool, err error) {
	rows, err := tx.Query(ctx, `SELECT r.decision FROM risk_reviews r
		JOIN risk_assessments a ON a.id = r.assessment_id
		WHERE a.canonical_digest=$1 AND r.reviewer_id <> $2 AND a.created_at >= $3 AND a.expires_at > $4
		ORDER BY r.created_at DESC LIMIT 1`, canon, actor, now.Add(-24*time.Hour), now)
	if err != nil {
		return false, false, database.MapError(err)
	}
	defer rows.Close()
	if !rows.Next() {
		return false, false, rows.Err()
	}
	var d string
	if err := rows.Scan(&d); err != nil {
		return false, false, database.MapError(err)
	}
	return d == "approved", d == "rejected", nil
}

// AssessStandalone runs Assess in its own transaction (beneficiary
// lifecycle entry points with no surrounding money tx).
func (s *Service) AssessStandalone(ctx context.Context, in OpInput) (*Result, error) {
	var res *Result
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		res, err = s.Assess(ctx, tx, in)
		return err
	})
	return res, err
}

// ReviewDecision records an independent review decision. It requires
// the risk:review permission (re-read in-tx), forbids self-review
// (reviewer != operation actor and != account holder), requires fresh
// AAL2 authentication for privileged reviewers, and can never clear a
// BLOCK (hard prohibition) assessment.
func (s *Service) ReviewDecision(ctx context.Context, reviewerID uuid.UUID, sessionID *uuid.UUID, assessmentID uuid.UUID, decision, reason string) error {
	if decision != "approved" && decision != "rejected" {
		return fmt.Errorf("risk: invalid review decision")
	}
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := rbac.NewRepository().CheckInTx(ctx, tx, reviewerID, rbac.PermRiskReview); err != nil {
			return err
		}
		var actorID, userID *uuid.UUID
		var aDecision, aOpType, aOpID string
		var expires time.Time
		err := tx.QueryRow(ctx, `SELECT actor_id, user_id, decision, expires_at, operation_type, operation_id FROM risk_assessments WHERE id=$1 FOR UPDATE`, assessmentID).
			Scan(&actorID, &userID, &aDecision, &expires, &aOpType, &aOpID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrAssessmentNotFound
			}
			return database.MapError(err)
		}
		if expires.Before(time.Now()) {
			// Expiry checked again with DB time below via lock read; wall
			// clock is only a pre-check, DB now() governs persistence.
			var dbNow time.Time
			_ = tx.QueryRow(ctx, `SELECT now()`).Scan(&dbNow)
			if expires.Before(dbNow) {
				return ErrAssessmentExpired
			}
		}
		if actorID != nil && *actorID == reviewerID {
			return ErrSelfReview
		}
		if userID != nil && *userID == reviewerID {
			return ErrSelfReview
		}
		if decision == "approved" && aDecision == DecisionBlock {
			return ErrHardProhibition
		}
		// Fresh strong authentication for privileged reviewers.
		priv, perr := rbac.NewRepository().HasPrivilegedRole(ctx, tx, reviewerID)
		if perr != nil {
			return perr
		}
		if priv {
			if sessionID == nil {
				return rbac.ErrForbidden
			}
			var aal int
			var strongAt *time.Time
			var dbNow time.Time
			if err := tx.QueryRow(ctx, `SELECT aal, strong_auth_time, now() FROM auth_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`,
				*sessionID, reviewerID).Scan(&aal, &strongAt, &dbNow); err != nil {
				return rbac.ErrForbidden
			}
			if aal < 2 || strongAt == nil || dbNow.Sub(*strongAt) > 15*time.Minute {
				return rbac.ErrForbidden
			}
		}
		// Authoritative write via the SECURITY DEFINER function
		// (migration 00027): re-validates expiry, hard-prohibition bar,
		// self-review, permission and privileged freshness in the DB.
		// Runtime roles hold no direct INSERT on risk_reviews.
		var reviewID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT record_risk_review($1,$2,$3,$4,$5)`,
			assessmentID, reviewerID, sessionID, decision, reason).Scan(&reviewID); err != nil {
			msg := err.Error()
			switch {
			case strings.Contains(msg, "self review"):
				return ErrSelfReview
			case strings.Contains(msg, "hard prohibition"):
				return ErrHardProhibition
			case strings.Contains(msg, "expired"):
				return ErrAssessmentExpired
			case strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate"):
				return ErrReviewAlreadyDecided
			case strings.Contains(msg, "assessment not found"):
				return ErrAssessmentNotFound
			case strings.Contains(msg, "permission") || strings.Contains(msg, "fresh authentication"):
				return rbac.ErrForbidden
			default:
				return database.MapError(err)
			}
		}
		// Deposit velocity restriction clearance (§D): only an
		// APPROVED independent review clears a deposit distribution
		// hold — never owner salary confirmation alone.
		if decision == "approved" && aOpType == OpDepositIngest && aOpID != "" {
			if _, err := tx.Exec(ctx, `UPDATE salary_deposits SET risk_hold=false WHERE id=$1 AND risk_hold`, aOpID); err != nil {
				return database.MapError(err)
			}
		}
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &reviewerID, ActorType: "admin", SessionID: sessionID,
			Permission: rbac.PermRiskReview, Action: "risk.review_decided",
			TargetType: "risk_assessment", TargetID: assessmentID.String(),
			Outcome: rbac.AuditSuccess, ReasonCode: decision,
			Metadata: map[string]any{"decision": decision, "assessment_id": assessmentID.String()},
		})
	})
}

// ActivatePolicy consumes a risk.policy.activate approval intent and
// activates the draft policy atomically (prior active policy is
// deactivated in the same tx; history is never edited).
func (s *Service) ActivatePolicy(ctx context.Context, policyID, intentID, executorID uuid.UUID, sessionID *uuid.UUID) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.approvalsSvc.ConsumeForOperationX(ctx, tx, intentID, "risk.policy.activate", policyID.String(), executorID, sessionID); err != nil {
			return err
		}
		var mode string
		if err := tx.QueryRow(ctx, `SELECT mode FROM risk_policies WHERE id=$1`, policyID).Scan(&mode); err != nil {
			return database.MapError(err)
		}
		// Definer activation (migration 00027): verifies the freshly
		// consumed intent targets exactly this policy and was made by
		// a distinct maker; runtime roles hold no direct activation
		// column UPDATE.
		if _, err := tx.Exec(ctx, `SELECT activate_risk_policy($1,$2,$3)`, policyID, intentID, executorID); err != nil {
			return database.MapError(err)
		}
		return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
			ActorID: &executorID, ActorType: "admin", SessionID: sessionID,
			Permission: rbac.PermRiskPolicyDecide, Action: "risk.policy_changed",
			TargetType: "risk_policy", TargetID: policyID.String(),
			Outcome: rbac.AuditSuccess, ReasonCode: "activated",
			Metadata: map[string]any{"policy_mode": mode, "operation_type": "risk.policy.activate"},
		})
	})
}

// CreatePolicyDraft inserts an inactive policy version with rules.
// Runtime roles cannot insert active rows (migration trigger) and
// cannot update rule thresholds afterward (immutable trigger).
func (s *Service) CreatePolicyDraft(ctx context.Context, creatorID uuid.UUID, name, mode string, rules []Rule) (uuid.UUID, int, error) {
	switch mode {
	case "observe", "enforce", "disabled":
	default:
		return uuid.Nil, 0, ErrInvalidPolicy
	}
	for _, r := range rules {
		if !knownRules[r.RuleID] {
			return uuid.Nil, 0, ErrInvalidPolicy
		}
	}
	var id uuid.UUID
	var version int
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version),0)+1 FROM risk_policies`).Scan(&version); err != nil {
			return database.MapError(err)
		}
		if err := tx.QueryRow(ctx, `INSERT INTO risk_policies (version, name, mode, active, created_by)
			VALUES ($1,$2,$3,false,$4) RETURNING id`, version, name, mode, creatorID).Scan(&id); err != nil {
			return database.MapError(err)
		}
		for _, r := range rules {
			params := r.Params
			if len(params) == 0 {
				params = json.RawMessage(`{}`)
			}
			onExceed := r.OnExceed
			if onExceed == "" {
				onExceed = DecisionHold
			}
			scope := r.Scope
			if _, err := tx.Exec(ctx, `INSERT INTO risk_policy_rules
				(policy_id, rule_id, scope, comparator, threshold_count, threshold_kobo, window_seconds, on_exceed, cooling_minutes, params)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				id, r.RuleID, scope, r.Comparator, r.ThresholdCount, r.ThresholdKobo, r.WindowSeconds, onExceed, r.CoolingMinutes, params); err != nil {
				return database.MapError(err)
			}
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, 0, err
	}
	return id, version, nil
}

// ParityReport is the observe-mode aggregate (§Q): hypothetical vs
// mandatory outcomes over persisted assessments. Heuristic flags are
// NOT fraud classifications; no accuracy claims are made.
type ParityReport struct {
	TotalAssessments         int64            `json:"total_assessments"`
	ByDecision               map[string]int64 `json:"by_decision"`
	ByMode                   map[string]int64 `json:"by_mode"`
	HypotheticalHolds        int64            `json:"hypothetical_holds"`
	HypotheticalBlocks       int64            `json:"hypothetical_blocks"`
	MandatoryBlocks          int64            `json:"mandatory_blocks"`
	VelocityRejections       int64            `json:"velocity_rejections"`
	MissingSignalAssessments int64            `json:"missing_signal_assessments"`
	ReviewQueuePending       int64            `json:"review_queue_pending"`
	OldestReviewAgeSeconds   int64            `json:"oldest_review_age_seconds"`
}

// Parity computes aggregate observe-parity metrics (allowlisted
// aggregates only; no per-user data leaves this call).
func (s *Service) Parity(ctx context.Context, q database.Querier) (*ParityReport, error) {
	rep := &ParityReport{ByDecision: map[string]int64{}, ByMode: map[string]int64{}}
	hard := `('["account_suspended"]'::jsonb)`
	_ = hard
	rows, err := q.Query(ctx, `SELECT decision, policy_mode, COUNT(*) FROM risk_assessments GROUP BY decision, policy_mode`)
	if err != nil {
		return nil, database.MapError(err)
	}
	for rows.Next() {
		var d, m string
		var n int64
		if err := rows.Scan(&d, &m, &n); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		rep.ByDecision[d] += n
		rep.ByMode[m] += n
		rep.TotalAssessments += n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, database.MapError(err)
	}
	hardCodes := []string{"account_suspended", "ownership_tier_required", "contradictory_evidence", "provider_disabled", "insufficient_balance", "ownership_violation", "beneficiary_unavailable", "missing_policy", "invalid_policy", "review_rejected"}
	hardExpr := "false"
	for _, c := range hardCodes {
		hardExpr += " OR reason_codes @> '[\"" + c + "\"]'::jsonb"
	}
	one := func(query string) int64 {
		var n int64
		_ = q.QueryRow(ctx, query).Scan(&n)
		return n
	}
	rep.HypotheticalHolds = one(`SELECT COUNT(*) FROM risk_assessments WHERE policy_mode='observe' AND decision IN ('HOLD','REQUIRE_STEP_UP','REQUIRE_INDEPENDENT_REVIEW')`)
	rep.HypotheticalBlocks = one(`SELECT COUNT(*) FROM risk_assessments WHERE policy_mode='observe' AND decision='BLOCK' AND NOT (` + hardExpr + `)`)
	rep.MandatoryBlocks = one(`SELECT COUNT(*) FROM risk_assessments WHERE decision='BLOCK' AND (` + hardExpr + `)`)
	rep.VelocityRejections = one(`SELECT COUNT(*) FROM risk_assessments WHERE reason_codes @> '["velocity_limit"]'::jsonb OR reason_codes @> '["beneficiary_velocity_limit"]'::jsonb`)
	rep.MissingSignalAssessments = one(`SELECT COUNT(*) FROM risk_assessments WHERE COALESCE(signal_snapshot->>'device_state','unknown')='unknown'`)
	rep.ReviewQueuePending = one(`SELECT COUNT(*) FROM risk_assessments WHERE review_status='pending' AND expires_at > now()`)
	rep.OldestReviewAgeSeconds = one(`SELECT COALESCE(EXTRACT(EPOCH FROM (now() - MIN(created_at))),0)::bigint FROM risk_assessments WHERE review_status='pending' AND expires_at > now()`)
	return rep, nil
}

// RebindDigests rotates destination digests to this service's pepper
// epoch (fail-closed rotation procedure, §H): recomputes beneficiary
// digests, pending/processing payout snapshots, and live velocity
// reservation destination keys. Historical assessments are immutable
// and keep their digests — held operations must be reassessed after a
// rotation (canonical digests change). Counts returned per category
// via the error-free path only; caller must freeze execution
// (policy disabled is NOT sufficient — hard gates remain; use a
// maintenance window) while it runs.
func (s *Service) RebindDigests(ctx context.Context) (beneficiaries, payouts, reservations int64, err error) {
	if s.pepper == "" {
		return 0, 0, 0, fmt.Errorf("risk: pepper required for digest rebind")
	}
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, bank_code, account_number, destination_digest FROM beneficiaries WHERE deleted_at IS NULL`)
		if err != nil {
			return database.MapError(err)
		}
		type row struct {
			id        uuid.UUID
			bank      string
			acct      string
			oldDigest string
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.bank, &r.acct, &r.oldDigest); err != nil {
				rows.Close()
				return database.MapError(err)
			}
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return database.MapError(err)
		}
		for _, r := range list {
			d := s.DestinationDigest(r.bank, r.acct)
			tag, err := tx.Exec(ctx, `UPDATE beneficiaries SET destination_digest=$2 WHERE id=$1 AND destination_digest IS DISTINCT FROM $2`, r.id, d)
			if err != nil {
				return database.MapError(err)
			}
			beneficiaries += tag.RowsAffected()
			tag, err = tx.Exec(ctx, `UPDATE payouts p SET destination_digest=$2 FROM beneficiaries b WHERE b.id=p.beneficiary_id AND b.id=$1 AND p.status IN ('pending','processing') AND p.destination_digest IS DISTINCT FROM $2`, r.id, d)
			if err != nil {
				return database.MapError(err)
			}
			payouts += tag.RowsAffected()
			tag, err = tx.Exec(ctx, `UPDATE velocity_reservations SET destination_digest=$1, scope_key=CASE WHEN scope_key LIKE 'destination:%' THEN 'destination:'||$1 ELSE scope_key END
				WHERE state IN ('reserved','consumed') AND destination_digest=$2 AND destination_digest<>''`, d, r.oldDigest)
			if err != nil {
				return database.MapError(err)
			}
			reservations += tag.RowsAffected()
		}
		return nil
	})
	return beneficiaries, payouts, reservations, err
}
