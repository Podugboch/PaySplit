package risk

import (
	"context"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// collectSignals builds the allowlisted signal snapshot from trusted
// database facts only (in-tx reads; no external calls). Client-supplied
// values (amount, device raw id) are recorded as operation inputs, never
// as trusted history. Missing data is explicit (*_present=false);
// absence never silently scores as zero-risk history — rules see the
// presence flags and the device falls back to "unknown".
func (s *Service) collectSignals(ctx context.Context, tx pgx.Tx, in OpInput, now time.Time, accountCreated, benFirstSeen, benCreated time.Time, benChangedAt *time.Time, benPresent bool) (map[string]any, error) {
	snap := map[string]any{
		"operation_type": in.OperationType,
		"amount_kobo":    in.AmountKobo,
	}
	sumPayouts := func(since time.Time) (int64, int64, error) {
		var cnt, sum int64
		err := tx.QueryRow(ctx, `SELECT COUNT(*), COALESCE(SUM(amount_kobo),0) FROM payouts
			WHERE user_id=$1 AND created_at >= $2 AND status IN ('pending','processing','success','failed','reversed')`, in.UserID, since).Scan(&cnt, &sum)
		return cnt, sum, err
	}
	dayAgo := now.Add(-24 * time.Hour)
	weekAgo := now.Add(-7 * 24 * time.Hour)
	c24, s24, err := sumPayouts(dayAgo)
	if err != nil {
		return nil, database.MapError(err)
	}
	snap["payout_count_24h"] = c24
	snap["payout_amount_24h_kobo"] = s24
	snap["history_present"] = true
	_, s7, err := sumPayouts(weekAgo)
	if err != nil {
		return nil, database.MapError(err)
	}
	snap["payout_amount_7d_kobo"] = s7

	var depCnt, depSum int64
	if err := tx.QueryRow(ctx, `SELECT COUNT(*), COALESCE(SUM(amount_kobo),0) FROM salary_deposits
		WHERE user_id=$1 AND created_at >= $2`, in.UserID, dayAgo).Scan(&depCnt, &depSum); err != nil {
		return nil, database.MapError(err)
	}
	snap["deposit_count_24h"] = depCnt
	snap["deposit_amount_24h_kobo"] = depSum

	var payFails int64
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM payouts WHERE user_id=$1 AND status='failed' AND created_at >= $2`, in.UserID, dayAgo).Scan(&payFails); err != nil {
		return nil, database.MapError(err)
	}
	snap["payout_failures_24h"] = payFails

	var disc int64
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM financial_discrepancies d
		JOIN payouts p ON p.id::text = d.entity_id
		WHERE p.user_id=$1 AND d.status IN ('open','acknowledged')`, in.UserID).Scan(&disc); err != nil {
		return nil, database.MapError(err)
	}
	snap["unresolved_discrepancies"] = disc

	snap["account_age_seconds"] = int64(now.Sub(accountCreated).Seconds())

	// Beneficiary timing: age since first seen; destination-change age
	// only when a material change timestamp exists.
	snap["beneficiary_present"] = benPresent
	if benPresent {
		base := benFirstSeen
		if base.IsZero() {
			base = benCreated
		}
		snap["beneficiary_age_seconds"] = int64(now.Sub(base).Seconds())
		if benChangedAt != nil {
			snap["destination_changed_seconds"] = int64(now.Sub(*benChangedAt).Seconds())
		}
		var destPays int64
		if in.BeneficiaryID != nil {
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM payouts WHERE beneficiary_id=$1 AND status='success'`, *in.BeneficiaryID).Scan(&destPays); err != nil {
				return nil, database.MapError(err)
			}
		}
		snap["payments_to_destination"] = destPays
	}

	// Recent security events from protected audit (trusted DB facts).
	recent := func(action string, window time.Duration) (bool, int64) {
		var at *time.Time
		err := tx.QueryRow(ctx, `SELECT MAX(occurred_at) FROM audit_events WHERE actor_id=$1 AND action=$2 AND occurred_at >= $3`,
			in.UserID, action, now.Add(-window)).Scan(&at)
		if err != nil || at == nil {
			return false, -1
		}
		return true, int64(now.Sub(*at).Seconds())
	}
	week := 7 * 24 * time.Hour
	v, _ := recent("auth.password_reset", week)
	snap["recent_password_reset"] = v
	v1, _ := recent("mfa.factor_activated", week)
	v2, _ := recent("mfa.factor_revoked", week)
	snap["recent_factor_change"] = v1 || v2
	v3, _ := recent("mfa.account_recovery_completed", week)
	snap["recent_recovery"] = v3

	var authFails int64
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events WHERE actor_id=$1 AND action='auth.login' AND outcome='failure' AND occurred_at >= $2`,
		in.UserID, dayAgo).Scan(&authFails); err != nil {
		return nil, database.MapError(err)
	}
	snap["auth_failures_24h"] = authFails

	// Device state (weak signal only; raw id is untrusted input).
	snap["device_present"] = in.DeviceRaw != ""
	switch {
	case in.DeviceRaw == "":
		snap["device_state"] = "unknown"
	default:
		h := s.DeviceHash(in.DeviceRaw)
		var revokedAt *time.Time
		err := tx.QueryRow(ctx, `SELECT revoked_at FROM recognized_devices WHERE user_id=$1 AND device_hash=$2`, in.UserID, h).Scan(&revokedAt)
		switch {
		case err != nil:
			snap["device_state"] = "unfamiliar"
		case revokedAt != nil:
			snap["device_state"] = "revoked"
		default:
			snap["device_state"] = "recognized"
		}
		snap["device_hash"] = h
	}

	// Provider health from persisted breaker state (never a live call
	// inside a money tx). Missing row => unknown.
	snap["provider_state"] = "unknown"
	if in.Provider != "" {
		var st string
		if err := tx.QueryRow(ctx, `SELECT state FROM circuit_breaker_state WHERE provider=$1`, in.Provider).Scan(&st); err == nil {
			snap["provider_state"] = st
		}
	}
	_ = uuid.Nil
	return snap, nil
}

// BenAgeSeconds is a small exported helper for tests/reporting.
func BenAgeSeconds(firstSeen, created time.Time, changedAt *time.Time, now time.Time) int64 {
	base := firstSeen
	if base.IsZero() {
		base = created
	}
	return int64(now.Sub(base).Seconds())
}

var _ = database.MapError
