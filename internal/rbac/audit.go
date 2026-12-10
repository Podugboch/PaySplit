package rbac

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Audit event outcomes.
const (
	AuditSuccess = "success"
	AuditFailure = "failure"
	AuditDenied  = "denied"
)

// AuditEvent is one protected-audit record. Metadata must be allowlisted
// by the caller (see AllowlistedMetadata) — never raw payloads, tokens,
// passwords, BVN/NIN, or keys.
type AuditEvent struct {
	ActorID       *uuid.UUID
	ActorType     string // user | admin | system | provider
	SessionID     *uuid.UUID
	Permission    string
	Action        string
	TargetType    string
	TargetID      string
	Outcome       string // success | failure | denied
	ReasonCode    string
	RequestID     string
	IP            string
	Metadata      map[string]any
	FormatVersion int
}

// appendAudit computes the canonical hash. The encoding is unambiguous:
// fields are length-prefixed so no concatenation ambiguity exists.
func canonicalAudit(e AuditEvent, seq int64, prevHash string) []byte {
	var b strings.Builder
	field := func(s string) {
		fmt.Fprintf(&b, "%d:%s;", len(s), s)
	}
	actor := ""
	if e.ActorID != nil {
		actor = e.ActorID.String()
	}
	session := ""
	if e.SessionID != nil {
		session = e.SessionID.String()
	}
	meta, _ := json.Marshal(e.Metadata)
	field("paysplit-audit-v1")
	field(fmt.Sprint(e.FormatVersion))
	field(fmt.Sprint(seq))
	field(prevHash)
	field(actor)
	field(e.ActorType)
	field(session)
	field(e.Permission)
	field(e.Action)
	field(e.TargetType)
	field(e.TargetID)
	field(e.Outcome)
	field(e.ReasonCode)
	field(e.RequestID)
	field(string(meta))
	return []byte(b.String())
}

func hashAudit(e AuditEvent, seq int64, prevHash string) string {
	sum := sha256.Sum256(canonicalAudit(e, seq, prevHash))
	return hex.EncodeToString(sum[:])
}

// AppendAudit inserts one event inside the caller's transaction,
// serialized by the audit_chain_head row lock so concurrent writers
// can never fork the chain. A failure here must abort the caller's
// privileged mutation (callers return the error).
func AppendAudit(ctx context.Context, tx pgx.Tx, e AuditEvent) error {
	if e.Outcome == "" || e.Action == "" {
		return fmt.Errorf("rbac audit: outcome and action are required")
	}
	if e.ActorType == "" {
		e.ActorType = "system"
	}
	if e.FormatVersion == 0 {
		e.FormatVersion = 1
	}
	if e.Metadata == nil {
		e.Metadata = map[string]any{}
	}
	e.Metadata = AllowlistedMetadata(e.Metadata)
	var lastSeq int64
	var lastHash string
	if err := tx.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain_head WHERE id = true FOR UPDATE`).Scan(&lastSeq, &lastHash); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// FAIL CLOSED (acceptance fix I): a missing head over existing
			// events is tampering or corruption — never silently mint a
			// new genesis. Only a completely empty audit trail may seed.
			var existing int64
			if cerr := tx.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&existing); cerr != nil {
				return database.MapError(cerr)
			}
			if existing > 0 {
				return fmt.Errorf("rbac audit: chain head missing over %d existing events (tamper suspected); refusing to reset genesis", existing)
			}
			if _, ierr := tx.Exec(ctx, `INSERT INTO audit_chain_head (id, last_seq, last_hash) VALUES (true, 0, 'GENESIS') ON CONFLICT (id) DO NOTHING`); ierr != nil {
				return database.MapError(ierr)
			}
			if err2 := tx.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain_head WHERE id = true FOR UPDATE`).Scan(&lastSeq, &lastHash); err2 != nil {
				return database.MapError(err2)
			}
		} else {
			return database.MapError(err)
		}
	}
	// Head-vs-history consistency: refuse to extend a chain whose head
	// disagrees with the stored tail (truncation/rollback detection).
	{
		var tailSeq int64
		var tailHash string
		tailErr := tx.QueryRow(ctx, `SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&tailSeq, &tailHash)
		if tailErr == nil {
			if tailSeq != lastSeq || tailHash != lastHash {
				return fmt.Errorf("rbac audit: chain head (%d) disagrees with tail (%d) — refusing to extend a corrupted chain", lastSeq, tailSeq)
			}
		} else if !errors.Is(tailErr, pgx.ErrNoRows) {
			return database.MapError(tailErr)
		} else if lastSeq != 0 {
			return fmt.Errorf("rbac audit: chain head at seq %d but no events exist — refusing", lastSeq)
		}
	}
	seq := lastSeq + 1
	hash := hashAudit(e, seq, lastHash)
	metaJSON, err := json.Marshal(e.Metadata)
	if err != nil {
		return fmt.Errorf("rbac audit: metadata encode: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events
		(seq, actor_id, actor_type, session_id, permission, action, target_type, target_id,
		 outcome, reason_code, request_id, ip, metadata, format_version, prev_hash, entry_hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULLIF($12::text,'')::inet,$13::jsonb,$14,$15,$16)`,
		seq, e.ActorID, e.ActorType, e.SessionID, e.Permission, e.Action, e.TargetType, e.TargetID,
		e.Outcome, e.ReasonCode, e.RequestID, e.IP, metaJSON, e.FormatVersion, lastHash, hash); err != nil {
		return database.MapError(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_chain_head SET last_seq = $1, last_hash = $2, updated_at = now() WHERE id = true`, seq, hash); err != nil {
		return database.MapError(err)
	}
	return nil
}

// AppendAuditBestEffort records an event in the caller's transaction but
// reports failure without failing the operation — for denial evidence
// that must survive business rollback, callers use a separate tx.
func AppendAuditBestEffort(ctx context.Context, tx pgx.Tx, e AuditEvent) error {
	return AppendAudit(ctx, tx, e)
}

// VerifyChain recomputes the full chain and head. Returns the first
// offending seq (0 = intact) and a descriptive error.
func VerifyChain(ctx context.Context, q database.Querier) (ok bool, badSeq int64, err error) {
	rows, err := q.Query(ctx, `SELECT seq, actor_id, actor_type, session_id, permission, action,
		target_type, target_id, outcome, reason_code, request_id, metadata, format_version, prev_hash, entry_hash
		FROM audit_events ORDER BY seq`)
	if err != nil {
		return false, 0, database.MapError(err)
	}
	defer rows.Close()
	prev := "GENESIS"
	var expectSeq int64 = 1
	count := int64(0)
	for rows.Next() {
		var e AuditEvent
		var seq int64
		var metaJSON []byte
		var storedPrev, storedHash string
		if err := rows.Scan(&seq, &e.ActorID, &e.ActorType, &e.SessionID, &e.Permission, &e.Action,
			&e.TargetType, &e.TargetID, &e.Outcome, &e.ReasonCode, &e.RequestID, &metaJSON, &e.FormatVersion, &storedPrev, &storedHash); err != nil {
			return false, 0, database.MapError(err)
		}
		_ = json.Unmarshal(metaJSON, &e.Metadata)
		if seq != expectSeq {
			return false, seq, fmt.Errorf("audit chain: sequence gap at %d (want %d)", seq, expectSeq)
		}
		if storedPrev != prev {
			return false, seq, fmt.Errorf("audit chain: broken prev link at seq %d", seq)
		}
		if hashAudit(e, seq, prev) != storedHash {
			return false, seq, fmt.Errorf("audit chain: hash mismatch at seq %d (event modified)", seq)
		}
		prev = storedHash
		expectSeq++
		count++
	}
	if err := rows.Err(); err != nil {
		return false, 0, database.MapError(err)
	}
	rows.Close()
	var headSeq int64
	var headHash string
	if err := q.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain_head WHERE id = true`).Scan(&headSeq, &headHash); err != nil {
		return false, 0, database.MapError(err)
	}
	if headSeq != count || headHash != prev {
		return false, headSeq, fmt.Errorf("audit chain: head mismatch (head seq=%d hash=%.8s…, chain seq=%d hash=%.8s…)", headSeq, headHash, count, prev)
	}
	return true, 0, nil
}

// ChainHead returns (seq, hash) for external anchoring/checkpoints.
func ChainHead(ctx context.Context, q database.Querier) (int64, string, error) {
	var seq int64
	var hash string
	err := q.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain_head WHERE id = true`).Scan(&seq, &hash)
	return seq, hash, database.MapError(err)
}

// auditMetaAllowlist: metadata keys permitted in protected audit events.
// Everything else is dropped before hashing/storage.
var auditMetaAllowlist = map[string]bool{
	"status": true, "permission": true, "role": true, "target_role": true,
	"reason": true, "amount_kobo": true, "reference": true, "provider": true,
	"attempt": true, "error_code": true, "count": true, "seq": true,
	"checkpoint_hash": true, "expires_at_set": true, "legacy_role": true,
	"new_status": true, "old_status": true, "new_role": true, "old_role": true,
	// Phase 15 MFA audit metadata (allowlisted identifiers only).
	"method": true, "aal": true, "factor_kind": true, "operation_type": true,
	"purpose": true, "restricted": true,
	// Phase 16 risk audit metadata (categories/ids only, never raw
	// destination details, device secrets, or signal values beyond counts).
	"decision": true, "effective_decision": true, "rule_id": true, "scope": true,
	"event_id": true, "event_type": true, "signature_kid": true, "conflict_category": true,
	"policy_version": true, "policy_mode": true, "assessment_id": true, "device_state": true,
	// Phase 18 worker fencing / integrity monitor (ids/categories only).
	"job_type": true, "worker_id": true, "fencing_token": true, "drift_kind": true,
}

// AllowlistedMetadata filters metadata to the allowlist (defence in
// depth: callers must still never put secrets here).
func AllowlistedMetadata(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if auditMetaAllowlist[k] {
			out[k] = v
		}
	}
	return out
}
