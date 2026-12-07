package salaryid

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
)

// ActivationUserReport is one user's activation-reconciliation row.
// It is READ-ONLY diagnosis: nothing here adjusts wallets, counters,
// or classifications to conceal drift (design §5.5/§8).
type ActivationUserReport struct {
	UserID              uuid.UUID `json:"user_id"`
	WalletAvailableKobo int64     `json:"wallet_available_kobo"`
	WalletReservedKobo  int64     `json:"wallet_reserved_kobo"`
	CounterIdentified   int64     `json:"counter_identified_kobo"`
	CounterUnconfirmed  int64     `json:"counter_unconfirmed_kobo"`
	CounterDeficit      int64     `json:"counter_deficit_kobo"`
	EntryIdentified     int64     `json:"entry_identified_kobo"`
	EntryUnconfirmed    int64     `json:"entry_unconfirmed_kobo"`
	EntryDeficit        int64     `json:"entry_deficit_kobo"`
	// CoverageGapKobo = (identified + unconfirmed - deficit + covered)
	// - wallet available. Zero in fully-wired steady state; non-zero flags
	// historical ambiguities (pre-provenance distributions, untracked
	// credits) for operator review — never auto-adjusted.
	CoverageGapKobo    int64    `json:"coverage_gap_kobo"`
	ProvenanceBalanced bool     `json:"provenance_balanced"`
	HasDrift           bool     `json:"has_drift"`
	Drifts             []string `json:"drifts,omitempty"`
}

// ActivationReport reconciles provenance counters against entries and
// against collection-wallet balances for every user with a collection
// wallet. It detects drift and historical ambiguities; it never invents
// salary eligibility and never adjusts any balance.
func (s *Service) ActivationReport(ctx context.Context, q database.Querier) ([]ActivationUserReport, error) {
	rows, err := q.Query(ctx, `SELECT user_id, available_balance, reserved_balance
		FROM wallets WHERE type = 'collection' ORDER BY user_id`)
	if err != nil {
		return nil, database.MapError(err)
	}
	type wal struct {
		userID      uuid.UUID
		avail, resv int64
	}
	var wals []wal
	for rows.Next() {
		var w wal
		if err := rows.Scan(&w.userID, &w.avail, &w.resv); err != nil {
			rows.Close()
			return nil, database.MapError(err)
		}
		wals = append(wals, w)
	}
	rows.Close()
	if err := database.MapError(rows.Err()); err != nil {
		return nil, err
	}
	out := make([]ActivationUserReport, 0, len(wals))
	for _, w := range wals {
		rep, err := s.ReconcileProvenance(ctx, q, w.userID)
		if err != nil {
			return nil, err
		}
		cov := rep
		ar := ActivationUserReport{
			UserID:              w.userID,
			WalletAvailableKobo: w.avail,
			WalletReservedKobo:  w.resv,
			CounterIdentified:   rep.CounterIdentified,
			CounterUnconfirmed:  rep.CounterUnconfirmed,
			CounterDeficit:      rep.CounterDeficit,
			EntryIdentified:     rep.EntryIdentified,
			EntryUnconfirmed:    rep.EntryUnconfirmed,
			EntryDeficit:        rep.EntryDeficit,
			ProvenanceBalanced:  rep.Balanced,
			Drifts:              rep.Drifts,
		}
		ar.CoverageGapKobo = (ar.CounterIdentified + ar.CounterUnconfirmed - ar.CounterDeficit + cov.CoveredTotalKobo) - ar.WalletAvailableKobo
		ar.HasDrift = !ar.ProvenanceBalanced || ar.CoverageGapKobo != 0
		out = append(out, ar)
	}
	return out, nil
}
