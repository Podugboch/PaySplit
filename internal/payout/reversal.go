package payout

import (
	"context"
	"errors"
	"fmt"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrInvalidReversalAmount is returned for non-positive reversal amounts.
var ErrInvalidReversalAmount = errors.New("payout: reversal amount must be positive")

// HandleVerifiedDepositReversal applies a provider-verified incoming
// deposit reversal (Phase 10C.4, decision 6) in one transaction:
//
//   - immutable compensating ledger posting reversing the wallet credit
//     up to the currently available balance (never overdraws the
//     projection; completed external payouts are NOT assumed recoverable),
//   - provenance reversal debit via salaryid.ReversalDebit (unconsumed
//     bucket amounts debit their bucket; consumed portions become
//     deficit, which suspends further automatic identified spending),
//   - a reconciliation incident (financial_discrepancies) and a user
//     notification, atomically with the above.
//
// Idempotent: a deposit already in held_reversed state is a no-op.
// amountKobo is capped at the deposit amount.
func (s *Service) HandleVerifiedDepositReversal(ctx context.Context, depositID uuid.UUID, amountKobo int64) error {
	if amountKobo <= 0 {
		return ErrInvalidReversalAmount
	}
	return s.db.RetryTx(ctx, pgx.TxOptions{}, 3, func(tx pgx.Tx) error {
		if err := s.fenceTarget(ctx, tx, "deposit", depositID); err != nil {
			return err
		}
		// Final acceptance §D: a verified deposit reversal debits the
		// wallet/provenance — a financial mutation held during quarantine
		// (caller records/keeps the evidence; the pass re-runs after
		// clearance). Unverified evidence still only records incidents.
		if err := s.requireRecoveryClearedTx(ctx, tx); err != nil {
			return err
		}
		d, err := s.repo.GetDepositForUpdate(ctx, tx, depositID)
		if err != nil {
			return err
		}
		if d.ClassificationStatus == "held_reversed" {
			return nil // already reversed (idempotent)
		}
		amount := amountKobo
		if amount > d.AmountKobo {
			amount = d.AmountKobo
		}
		u, err := s.users.GetByID(ctx, tx, d.UserID)
		if err != nil {
			return err
		}
		collection, err := s.wallets.CollectionWalletForUpdate(ctx, tx, d.UserID)
		if err != nil {
			return err
		}
		debitAmt := amount
		if debitAmt > collection.AvailableBalance {
			debitAmt = collection.AvailableBalance
		}
		if debitAmt > 0 {
			if _, err := s.wallets.ReverseDepositCredit(ctx, tx, collection.ID, debitAmt,
				"deposit_reversal:"+d.ID.String(), "Reversal of deposit "+d.ProviderReference); err != nil {
				return err
			}
		}
		var deficit int64
		if s.salaryID != nil {
			deficit, err = s.salaryID.ReversalDebit(ctx, tx, d.UserID, d.ID, amount,
				"reversal:"+d.ID.String(), "system:reversal-detector", "verified_provider_reversal")
			if err != nil {
				return err
			}
		}
		detail := fmt.Sprintf("verified reversal amount %d, wallet debited %d, deficit %d", amount, debitAmt, deficit)
		if _, err := s.repo.InsertDiscrepancy(ctx, tx, "incoming_deposit_reversed", "salary_deposit",
			d.ID.String(), d.ProviderReference, "high", detail); err != nil {
			return err
		}
		if err := s.notifications.EnqueuePayoutResultDeduped(ctx, tx, u, amount,
			"deposit "+d.ProviderReference, "reversed",
			"A verified reversal was applied to a deposit in your collection account. "+detail+". Automatic distributions are suspended while any deficit remains.",
			"reversal:"+d.ID.String()); err != nil {
			s.log.Error("enqueue reversal notification", "error", err)
		}
		return nil
	})
}

// ReportUnverifiedReversalEvidence records an incident for reversal-like
// evidence that is NOT verified: no financial debits are ever taken from
// unverified evidence (decision 6). Automation is not suspended by an
// unverified report alone; the incident is for operator review.
func (s *Service) ReportUnverifiedReversalEvidence(ctx context.Context, depositID uuid.UUID, reference, detail string) {
	s.RecordDiscrepancy(ctx, "unverified_reversal_evidence", "salary_deposit",
		depositID.String(), reference, "medium", detail)
}

// distributionSuspended reports whether a reversal deficit currently
// suspends automatic identified distribution for the user (decision 6).
func (s *Service) distributionSuspended(ctx context.Context, q database.Querier, userID uuid.UUID) bool {
	if s.salaryID == nil {
		return false
	}
	bal, err := s.salaryID.GetBalances(ctx, q, userID)
	if err != nil {
		return false
	}
	return bal.Deficit > 0
}

// VerifyDepositReversals is the bounded periodic reversal verification
// pass (Phase 10C.5): for recently eligible deposits, fetch the verified
// transaction and run the conservative detector. Verified exact
// reversals are applied through HandleVerifiedDepositReversal;
// reversal-like-but-not-exact evidence becomes an incident only.
// Provider failures skip the deposit this pass (next pass retries) and
// never debit anything.
func (s *Service) VerifyDepositReversals(ctx context.Context, limit int) (checked, reversed int, err error) {
	if limit <= 0 {
		limit = 50
	}
	// Oldest-first: every pass makes progress through the backlog and
	// reversed deposits leave the eligible set, so no deposit starves
	// behind newer arrivals (Phase 10D pagination fix).
	// Fair progress (Phase 10D.1): least-recently-checked first, where a
	// never-checked deposit is positioned by its arrival time. A plain
	// NULLS FIRST would always serve never-checked arrivals ahead of
	// re-checks, so under continuous arrivals an already-checked deposit
	// could starve forever; COALESCE keeps the queue ordered by effective
	// age and checking an entry moves it to the back. Checked timestamps
	// are durable (migration 00015), so progress survives restarts.
	rows, err := s.db.Pool.Query(ctx, `SELECT id, provider, provider_reference
		FROM salary_deposits WHERE classification_status = 'salary_eligible'
		ORDER BY COALESCE(reversal_checked_at, created_at) ASC, id ASC LIMIT $1`, limit)
	if err != nil {
		return 0, 0, err
	}
	type depRef struct {
		id       uuid.UUID
		provider string
		ref      string
	}
	var deps []depRef
	for rows.Next() {
		var d depRef
		if err := rows.Scan(&d.id, &d.provider, &d.ref); err != nil {
			rows.Close()
			return 0, 0, err
		}
		deps = append(deps, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	for _, d := range deps {
		txnSvc := s.depositProviders[d.provider]
		if txnSvc == nil && d.provider == "paystack" {
			txnSvc = s.deposits
		}
		if txnSvc == nil {
			continue
		}
		rec, verr := txnSvc.VerifyTransaction(ctx, d.ref)
		if verr != nil {
			// Provider outage/transient: do not mark checked (retried next
			// pass, still at the head of the queue). Terminal errors
			// (record definitively absent) mark checked to avoid hot loops.
			var pe *gateway.ProviderError
			if errors.As(verr, &pe) && !pe.Ambiguous() && pe.Kind != gateway.ErrCircuitOpen && !pe.PreSubmission {
				_, _ = s.db.Pool.Exec(ctx, `UPDATE salary_deposits
					SET reversal_checked_at = now(), reversal_check_attempts = reversal_check_attempts + 1
					WHERE id = $1`, d.id)
			} else {
				s.log.Warn("reversal verification lookup failed; skipping", "deposit_id", d.id, "error", verr)
			}
			continue
		}
		_, _ = s.db.Pool.Exec(ctx, `UPDATE salary_deposits
			SET reversal_checked_at = now(), reversal_check_attempts = reversal_check_attempts + 1
			WHERE id = $1`, d.id)
		if rec == nil || rec.Reference != d.ref {
			continue
		}
		checked++
		switch salaryid.EvaluateReversalEvidence(rec.Status, rec.RawStatus, true) {
		case salaryid.ReversalVerified:
			if rec.AmountKobo <= 0 {
				s.ReportUnverifiedReversalEvidence(ctx, d.id, d.ref, "verified reversal record with non-positive amount")
				continue
			}
			if err := s.HandleVerifiedDepositReversal(ctx, d.id, rec.AmountKobo); err != nil {
				return checked, reversed, err
			}
			reversed++
		case salaryid.ReversalUnverifiedIncident:
			s.ReportUnverifiedReversalEvidence(ctx, d.id, d.ref,
				"verified record shows reversal-like status "+rec.RawStatus+" (not exact reversed); no debit taken")
		}
	}
	return checked, reversed, nil
}

// activationBlocked reports whether provenance reconciliation drift (or a
// wallet-coverage gap) suspends automatic distribution for this user
// (Phase 10C.5, decision 5). Fail-closed: reconciliation errors block.
func (s *Service) activationBlocked(ctx context.Context, q database.Querier, userID uuid.UUID, walletAvailableKobo int64) bool {
	if s.salaryID == nil {
		return false
	}
	rep, err := s.salaryID.ReconcileProvenance(ctx, q, userID)
	if err != nil {
		return true
	}
	if !rep.Balanced {
		return true
	}
	gap := (rep.CounterIdentified + rep.CounterUnconfirmed - rep.CounterDeficit + rep.CoveredTotalKobo) - walletAvailableKobo
	return gap != 0
}
