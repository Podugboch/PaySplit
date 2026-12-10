package payout

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/google/uuid"
)

// DepositCursor is the persisted reconciliation cursor for Paystack deposits.
const DepositCursor = "paystack_deposits"

// dedicatedNUBAN is the documented Paystack authorization channel for
// dedicated virtual account payments.
const dedicatedNUBAN = "dedicated_nuban"

// RawEventRetention mirrors the webhook raw-payload retention default.
const RawEventRetention = 30 * 24 * time.Hour

// PurgeExpiredRawEvents wipes deposit raw_event projections past retention
// (pending-evidence deposits are excluded by the repository query).
func (s *Service) PurgeExpiredRawEvents(ctx context.Context) (int64, error) {
	return s.repo.PurgeExpiredRawEvents(ctx, s.db.Pool, time.Now().Add(-RawEventRetention))
}

// ReconcileDeposits discovers successful collections in the window after the
// persisted cursor, verifies each one, and credits only transactions that are
// authoritatively attributed to a PaySplit salary collection account. The
// cursor is advanced only after a page is fully processed.
func (s *Service) ReconcileDeposits(ctx context.Context, limit int) (int, error) {
	providers := s.depositProviders
	if len(providers) == 0 && s.deposits != nil {
		providers = map[string]gateway.TransactionService{"paystack": s.deposits}
	}
	if len(providers) == 0 {
		return 0, ErrProviderUnavailable
	}
	runID, err := s.repo.StartRun(ctx, s.db.Pool, "deposits")
	if err != nil {
		return 0, err
	}
	var reconciled, scanned, discrepancies int
	var runErr error
	if psvc, ok := providers["paystack"]; ok && psvc != nil {
		var r, sc, d int
		r, sc, d, runErr = s.reconcileDeposits(ctx, limit, psvc)
		reconciled += r
		scanned += sc
		discrepancies += d
	}
	if runErr == nil {
		if msvc, ok := providers["monnify"]; ok && msvc != nil {
			var r, sc, d int
			r, sc, d, runErr = s.reconcileMonnifyDeposits(ctx, limit, msvc)
			reconciled += r
			scanned += sc
			discrepancies += d
		}
	}
	status, msg := "completed", ""
	if runErr != nil {
		status, msg = "failed", runErr.Error()
	}
	_ = s.repo.FinishRun(ctx, s.db.Pool, runID, status, scanned, reconciled, discrepancies, msg)
	return reconciled, runErr
}

func (s *Service) reconcileDeposits(ctx context.Context, limit int, psvc gateway.TransactionService) (reconciled, scanned, discrepancies int, err error) {
	now := time.Now().UTC()
	cursor, found, err := s.repo.GetCursor(ctx, s.db.Pool, DepositCursor)
	if err != nil {
		return 0, 0, 0, err
	}
	if !found {
		cursor = now.Add(-24 * time.Hour)
	}
	const perPage = 50
	newCursor := cursor
	page := 1
	for scanned < limit {
		txs, lerr := psvc.ListTransactions(ctx, gateway.TransactionQuery{
			From: cursor, To: now, Status: "success", Page: page, PerPage: perPage,
		})
		if lerr != nil {
			return reconciled, scanned, discrepancies, lerr
		}
		for i := range txs {
			credited, disc, derr := s.reconcileDeposit(ctx, psvc, &txs[i])
			if derr != nil {
				return reconciled, scanned, discrepancies, derr
			}
			scanned++
			if credited {
				reconciled++
			}
			if disc {
				discrepancies++
			}
			if txs[i].PaidAt != nil && txs[i].PaidAt.After(newCursor) {
				newCursor = *txs[i].PaidAt
			}
			if scanned >= limit {
				break
			}
		}
		if len(txs) < perPage {
			break
		}
		page++
	}
	if err := s.repo.SetCursor(ctx, s.db.Pool, DepositCursor, newCursor); err != nil {
		return reconciled, scanned, discrepancies, err
	}
	return reconciled, scanned, discrepancies, nil
}

// reconcileDeposit handles one listed transaction.
//
// Attribution rule (based on Paystack's documented charge.success
// authorization object for dedicated virtual accounts): a transaction is a
// salary deposit only when the authorization channel is "dedicated_nuban" AND
// the receiving account number equals a PaySplit collection account. A
// customer code or email alone is NOT sufficient: the same customer can make
// ordinary card/checkout payments or transfer to another account.
func (s *Service) reconcileDeposit(ctx context.Context, psvc gateway.TransactionService, tx *gateway.DepositRecord) (credited, discrepancy bool, err error) {
	if tx.Status != gateway.DepositSuccess || tx.Reference == "" || tx.AmountKobo <= 0 {
		return false, false, nil
	}
	if tx.Channel != dedicatedNUBAN {
		// Ordinary customer payment or unrelated transaction: never a salary
		// deposit. It is not an anomaly, so no discrepancy is raised.
		return false, false, nil
	}
	if tx.ReceiverAccountNumber == "" {
		return false, s.RecordDiscrepancy(ctx, "missing_attribution", "transaction", tx.Reference,
			tx.Reference, "high", "dedicated transfer without a receiver account number"), nil
	}
	userID, err := s.repo.GetCollectionAccountByAccountNumber(ctx, s.db.Pool, tx.ReceiverAccountNumber)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return false, s.RecordDiscrepancy(ctx, "unmatched_deposit", "transaction", tx.Reference,
				tx.Reference, "high", "transfer received by an account that is not an active PaySplit collection account"), nil
		}
		return false, false, err
	}
	if tx.Currency != "" && tx.Currency != "NGN" {
		return false, s.RecordDiscrepancy(ctx, "unsupported_currency", "transaction", tx.Reference,
			tx.Reference, "medium", "listed transaction currency is not NGN"), nil
	}
	// Authoritative verification before any credit.
	v, err := psvc.VerifyTransaction(ctx, tx.Reference)
	if err != nil {
		return false, false, err
	}
	if v == nil || v.Status != gateway.DepositSuccess || v.AmountKobo != tx.AmountKobo {
		return false, s.RecordDiscrepancy(ctx, "verification_mismatch", "transaction", tx.Reference,
			tx.Reference, "high", "listed transaction does not match its verified state"), nil
	}
	if v.ReceiverAccountNumber != "" && v.ReceiverAccountNumber != tx.ReceiverAccountNumber {
		return false, s.RecordDiscrepancy(ctx, "attribution_mismatch", "transaction", tx.Reference,
			tx.Reference, "high", "verified receiver account differs from the listed transaction"), nil
	}
	if v.Currency != "" && v.Currency != "NGN" {
		return false, s.RecordDiscrepancy(ctx, "unsupported_currency", "transaction", tx.Reference,
			tx.Reference, "medium", "verified transaction currency is not NGN"), nil
	}
	raw, _ := json.Marshal(map[string]any{
		"source": "reconciliation", "reference": v.Reference, "amount": v.AmountKobo,
		"currency": v.Currency, "paid_at": v.PaidAt, "receiver_account": v.ReceiverAccountNumber,
	})
	created, err := s.RecordDeposit(ctx, userID, v.AmountKobo, v.Reference, v.PaidAt, raw, salaryid.EvidenceSnapshot{
		Provider: "paystack", SenderName: v.SenderName, SenderBank: v.SenderBank,
		SenderAccountNumber: v.SenderBankAccountNumber, Narration: v.Narration,
	})
	if err != nil {
		return false, false, err
	}
	if created {
		s.log.Info("reconciled_missed_deposit", "reference", v.Reference, "user_id", userID, "amount", v.AmountKobo)
	}
	return created, false, nil
}

// ValidateDepositAttribution reports whether receiverAccount is an active
// collection account owned by userID.
func (s *Service) ValidateDepositAttribution(ctx context.Context, userID uuid.UUID, receiverAccount string) (bool, error) {
	owner, err := s.repo.GetCollectionAccountByAccountNumber(ctx, s.db.Pool, receiverAccount)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return owner == userID, nil
}

// CollectionAccountOwner resolves the user owning an active collection
// account by provider and provider-issued reference.
func (s *Service) CollectionAccountOwner(ctx context.Context, provider, providerAccountRef string) (uuid.UUID, error) {
	return s.repo.GetCollectionAccountOwnerByProviderReference(ctx, s.db.Pool, provider, providerAccountRef)
}

// RecordDiscrepancy persists a deduplicated discrepancy and logs one alert.
// It never touches ledger entries.
func (s *Service) RecordDiscrepancy(ctx context.Context, kind, entity, entityID, reference, severity, detail string) bool {
	inserted, err := s.repo.InsertDiscrepancy(ctx, s.db.Pool, kind, entity, entityID, reference, severity, detail)
	if err != nil {
		s.log.Error("record_discrepancy_failed", "kind", kind, "entity_id", entityID, "error", err)
		return false
	}
	if inserted {
		s.log.Error("financial_discrepancy_detected", "kind", kind, "entity", entity, "entity_id", entityID,
			"severity", severity, "detail", detail)
	}
	return inserted
}

// reconcileMonnifyDeposits discovers missed Monnify deposits by listing
// transactions per active reserved account (Monnify has no account-wide
// time-window listing). Every listed transaction is re-verified through
// Monnify before any credit, and attribution requires the verified
// transaction's product reference to belong to the account being scanned.
// Re-listing is idempotent: salary_deposits keys on (provider, reference).
func (s *Service) reconcileMonnifyDeposits(ctx context.Context, limit int, msvc gateway.TransactionService) (reconciled, scanned, discrepancies int, err error) {
	accounts, err := s.repo.ListCollectionAccountsByProvider(ctx, s.db.Pool, "monnify", limit)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, acct := range accounts {
		if scanned >= limit {
			break
		}
		for page := 0; scanned < limit; page++ {
			txs, lerr := msvc.ListTransactions(ctx, gateway.TransactionQuery{
				AccountReference: acct.ProviderAccountReference, Page: page, PerPage: 50,
			})
			if lerr != nil {
				return reconciled, scanned, discrepancies, lerr
			}
			for i := range txs {
				scanned++
				credited, disc, derr := s.reconcileMonnifyDeposit(ctx, msvc, acct, &txs[i])
				if derr != nil {
					return reconciled, scanned, discrepancies, derr
				}
				if credited {
					reconciled++
				}
				if disc {
					discrepancies++
				}
				if scanned >= limit {
					break
				}
			}
			if len(txs) < 50 {
				break
			}
		}
	}
	return reconciled, scanned, discrepancies, nil
}

func (s *Service) reconcileMonnifyDeposit(ctx context.Context, msvc gateway.TransactionService, acct CollectionAccountRef, tx *gateway.DepositRecord) (credited, discrepancy bool, err error) {
	if tx.Status != gateway.DepositSuccess || tx.Reference == "" || tx.AmountKobo <= 0 {
		return false, false, nil
	}
	v, err := msvc.VerifyTransaction(ctx, tx.Reference)
	if err != nil {
		return false, false, err
	}
	if v == nil || v.Status != gateway.DepositSuccess || v.AmountKobo != tx.AmountKobo {
		return false, s.RecordDiscrepancy(ctx, "verification_mismatch", "transaction", tx.Reference,
			tx.Reference, "high", "listed Monnify transaction does not match its verified state"), nil
	}
	if v.AccountReference != "" && !strings.EqualFold(v.AccountReference, acct.ProviderAccountReference) {
		return false, s.RecordDiscrepancy(ctx, "attribution_mismatch", "transaction", tx.Reference,
			tx.Reference, "high", "verified Monnify account reference differs from the account being scanned"), nil
	}
	if v.Currency != "" && v.Currency != "NGN" {
		return false, s.RecordDiscrepancy(ctx, "unsupported_currency", "transaction", tx.Reference,
			tx.Reference, "medium", "verified Monnify transaction currency is not NGN"), nil
	}
	owner, err := s.repo.GetCollectionAccountOwnerByProviderReference(ctx, s.db.Pool, "monnify", acct.ProviderAccountReference)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return false, s.RecordDiscrepancy(ctx, "unmatched_deposit", "transaction", tx.Reference,
				tx.Reference, "high", "Monnify reserved account reference does not belong to an active PaySplit account"), nil
		}
		return false, false, err
	}
	if owner != acct.UserID {
		return false, s.RecordDiscrepancy(ctx, "attribution_mismatch", "transaction", tx.Reference,
			tx.Reference, "high", "Monnify account owner changed during reconciliation"), nil
	}
	raw, _ := json.Marshal(map[string]any{
		"source": "reconciliation", "provider": "monnify", "reference": v.Reference,
		"amount_kobo": v.AmountKobo, "currency": v.Currency, "paid_at": v.PaidAt,
		"account_reference": acct.ProviderAccountReference,
	})
	created, err := s.RecordDepositFrom(ctx, "monnify", owner, v.AmountKobo, v.Reference, v.PaidAt, raw, salaryid.EvidenceSnapshot{
		Provider: "monnify", SenderName: v.SenderName, Narration: v.Narration,
	})
	if err != nil {
		return false, false, err
	}
	if created {
		s.log.Info("reconciled_missed_monnify_deposit", "reference", v.Reference, "user_id", owner)
	}
	return created, false, nil
}
