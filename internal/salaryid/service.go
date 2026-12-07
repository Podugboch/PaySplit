package salaryid

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Service implements the Phase 10C.1 provenance primitives and the
// Phase 10C.2 identification engine. Primitive methods run inside the
// caller's transaction (the caller owns commit/rollback and any
// preceding wallet locks, following the canonical order in models.go);
// engine methods (EnrichAndClassify, ConfirmSalary integration points)
// open their own short transactions via db.
type Service struct {
	db         *database.DB
	senderKeys SenderKeys
}

// NewService builds the provenance/identification service. keys carries
// the versioned sender-fingerprint key set (empty current key = no
// fingerprinting: deposits simply never auto-classify, fail-closed).
func NewService(db *database.DB, keys SenderKeys) *Service {
	return &Service{db: db, senderKeys: keys}
}

// SenderKeyConfigured reports whether fingerprinting is configured.
func (s *Service) SenderKeyConfigured() bool { return s.senderKeys.CurrentKey != "" }

// ---- internal row types ---------------------------------------------------

type depositRow struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	Provider   string
	AmountKobo int64
	Status     string
	Identified int64
	Consumed   int64
	PayrollID  *uuid.UUID
}

const depositCols = `id, user_id, provider, amount_kobo, classification_status,
	identified_kobo, consumed_kobo, payroll_source_id`

func scanDepositRow(row pgx.Row) (*depositRow, error) {
	var d depositRow
	err := row.Scan(&d.ID, &d.UserID, &d.Provider, &d.AmountKobo, &d.Status,
		&d.Identified, &d.Consumed, &d.PayrollID)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Service) lockDeposit(ctx context.Context, tx pgx.Tx, depositID uuid.UUID) (*depositRow, error) {
	d, err := scanDepositRow(tx.QueryRow(ctx,
		`SELECT `+depositCols+` FROM salary_deposits WHERE id = $1 FOR UPDATE`, depositID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDepositNotFound
		}
		return nil, database.MapError(err)
	}
	return d, nil
}

// lockBalances ensures the counter row exists, then locks it FOR UPDATE.
func (s *Service) lockBalances(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (*Balances, error) {
	if _, err := tx.Exec(ctx,
		`INSERT INTO user_provenance_balances (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING`,
		userID); err != nil {
		return nil, database.MapError(err)
	}
	b, err := s.GetBalancesLocked(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// GetBalancesLocked reads the counter row FOR UPDATE (row must exist;
// callers normally go through lockBalances which creates it first).
func (s *Service) GetBalancesLocked(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (*Balances, error) {
	var b Balances
	err := tx.QueryRow(ctx, `SELECT user_id, identified_unconsumed_kobo,
		unconfirmed_unconsumed_kobo, deficit_kobo
		FROM user_provenance_balances WHERE user_id = $1 FOR UPDATE`, userID).
		Scan(&b.UserID, &b.IdentifiedUnconsumed, &b.UnconfirmedUnconsumed, &b.Deficit)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &b, nil
}

// GetBalances reads the counter without locking (reporting/tests).
// A missing row reads as all-zero balances (no provenance activity yet).
func (s *Service) GetBalances(ctx context.Context, q database.Querier, userID uuid.UUID) (*Balances, error) {
	var b Balances
	err := q.QueryRow(ctx, `SELECT user_id, identified_unconsumed_kobo,
		unconfirmed_unconsumed_kobo, deficit_kobo
		FROM user_provenance_balances WHERE user_id = $1`, userID).
		Scan(&b.UserID, &b.IdentifiedUnconsumed, &b.UnconfirmedUnconsumed, &b.Deficit)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &Balances{UserID: userID}, nil
		}
		return nil, database.MapError(err)
	}
	return &b, nil
}

func (s *Service) storeBalances(ctx context.Context, tx pgx.Tx, b *Balances) error {
	if b.IdentifiedUnconsumed < 0 || b.UnconfirmedUnconsumed < 0 || b.Deficit < 0 {
		return ErrInvalidAmount
	}
	_, err := tx.Exec(ctx, `UPDATE user_provenance_balances
		SET identified_unconsumed_kobo = $2, unconfirmed_unconsumed_kobo = $3,
		    deficit_kobo = $4, updated_at = now()
		WHERE user_id = $1`,
		b.UserID, b.IdentifiedUnconsumed, b.UnconfirmedUnconsumed, b.Deficit)
	return database.MapError(err)
}

func (s *Service) entryByReference(ctx context.Context, q database.Querier, reference string) (*Entry, bool, error) {
	var e Entry
	err := q.QueryRow(ctx, `SELECT id, user_id, salary_deposit_id, payroll_source_id,
		split_execution_id, kind, bucket, amount_kobo, reference
		FROM provenance_entries WHERE reference = $1`, reference).
		Scan(&e.ID, &e.UserID, &e.SalaryDepositID, &e.PayrollSourceID,
			&e.SplitExecutionID, &e.Kind, &e.Bucket, &e.AmountKobo, &e.Reference)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, database.MapError(err)
	}
	return &e, true, nil
}

func (s *Service) insertEntry(ctx context.Context, tx pgx.Tx, e *Entry) error {
	err := tx.QueryRow(ctx, `INSERT INTO provenance_entries
		(user_id, salary_deposit_id, payroll_source_id, split_execution_id, kind, bucket, amount_kobo, reference)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		e.UserID, e.SalaryDepositID, e.PayrollSourceID, e.SplitExecutionID,
		e.Kind, e.Bucket, e.AmountKobo, e.Reference).Scan(&e.ID)
	if err != nil {
		if errors.Is(database.MapError(err), database.ErrConflict) {
			return ErrConflict
		}
		return database.MapError(err)
	}
	return nil
}

func (s *Service) writeEvent(ctx context.Context, tx pgx.Tx, depositID uuid.UUID, from, to, actor, reason string, payrollID *uuid.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO deposit_classification_events
		(salary_deposit_id, from_status, to_status, actor, payroll_source_id, reason)
		VALUES ($1,$2,$3,$4,$5,$6)`,
		depositID, nullString(from), to, actor, payrollID, reason)
	return database.MapError(err)
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// deficitCoveredForDeposit returns how much of this deposit's allocation
// was absorbed covering a pre-existing deficit (entries are negative).
func (s *Service) deficitCoveredForDeposit(ctx context.Context, tx pgx.Tx, depositID uuid.UUID) (int64, error) {
	var sum int64
	err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
		WHERE salary_deposit_id = $1 AND kind = 'deficit_covered'`, depositID).Scan(&sum)
	if err != nil {
		return 0, database.MapError(err)
	}
	return -sum, nil
}

// bucketAvailable computes one deposit's unconsumed amount per bucket
// PURELY from provenance entries (the record is the truth): a deposit
// with no credit entries has zero availability in every bucket,
// regardless of its amount_kobo or other deposits' counter balances.
// This is what keeps unattributable historical deposits unconfirmed.
func (s *Service) bucketAvailable(ctx context.Context, tx pgx.Tx, d *depositRow) (identAvail, unconfAvail int64, err error) {
	rows, err := tx.Query(ctx, `SELECT bucket, COALESCE(SUM(amount_kobo),0)
		FROM provenance_entries WHERE salary_deposit_id = $1
		  AND bucket IN ('identified','unconfirmed')
		GROUP BY bucket`, d.ID)
	if err != nil {
		return 0, 0, database.MapError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var bucket string
		var sum int64
		if err := rows.Scan(&bucket, &sum); err != nil {
			return 0, 0, database.MapError(err)
		}
		switch bucket {
		case BucketIdentified:
			identAvail = sum
		case BucketUnconfirmed:
			unconfAvail = sum
		}
	}
	if err := database.MapError(rows.Err()); err != nil {
		return 0, 0, err
	}
	if identAvail < 0 {
		identAvail = 0
	}
	if unconfAvail < 0 {
		unconfAvail = 0
	}
	return identAvail, unconfAvail, nil
}

// ---- payroll sources -------------------------------------------------------

// lockUserRow serializes payroll-source creation/reactivation per user
// (the split-rules cap uses the same pattern). Cross-instance safety comes
// from the database row lock, held to the end of the caller's transaction.
func lockUserRow(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOwnership
		}
		return database.MapError(err)
	}
	return nil
}

// dedupeFingerprints returns the candidate form set for a new/reactivated
// source: the caller-supplied set plus the primary fingerprint and its
// bare form, deduplicated. When the caller supplies no set (deposit
// sourced), FingerprintForms derives what is knowable from the stored
// fingerprint alone.
func dedupeFingerprints(primary string, supplied []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add(primary)
	for _, f := range supplied {
		add(f)
	}
	for _, f := range FingerprintForms(primary) {
		add(f)
	}
	return out
}

// activePayrollSourceOverlap reports whether an ACTIVE payroll source for
// (userID, provider), other than excludeID (nil = none), already covers
// any of the candidate fingerprint forms. Must be called under the
// per-user row lock for the guarantee to hold against concurrent writers.
func (s *Service) activePayrollSourceOverlap(ctx context.Context, tx pgx.Tx, userID uuid.UUID, provider string, candidates []string, excludeID *uuid.UUID) (bool, error) {
	if len(candidates) == 0 {
		return false, nil
	}
	q := `SELECT EXISTS(SELECT 1 FROM payroll_sources
		WHERE user_id = $1 AND provider = $2 AND is_active
		  AND (sender_fingerprints && $3::text[] OR sender_fingerprint = ANY($3::text[]))`
	args := []any{userID, provider, candidates}
	if excludeID != nil {
		q += ` AND id <> $4`
		args = append(args, *excludeID)
	}
	q += `)`
	var found bool
	if err := tx.QueryRow(ctx, q, args...).Scan(&found); err != nil {
		return false, database.MapError(err)
	}
	return found, nil
}

// CreatePayrollSource inserts a trusted payroll source for userID. The
// caller supplies the fingerprint (see FingerprintSenderAccount); raw
// sender account numbers are never accepted or stored here.
//
// B17 cross-version uniqueness: inside the caller's transaction this
// locks the user row, then rejects (ErrConflict) when any ACTIVE source
// for the same user+provider already covers any candidate fingerprint
// form (current, previous-key, or legacy bare forms — the caller supplies
// the full set via src.Fingerprints, see SenderKeys.AllFingerprints).
// The partial unique index on (user_id, provider, sender_fingerprint)
// remains as a same-version backstop. Historical rows are never deleted,
// merged, or reassigned; a conflict leaves the existing source untouched.
func (s *Service) CreatePayrollSource(ctx context.Context, tx pgx.Tx, src *PayrollSource) error {
	if src.UserID == uuid.Nil || src.Fingerprint == "" {
		return ErrInvalidAmount
	}
	if src.Provider != "paystack" && src.Provider != "monnify" {
		return ErrInvalidAmount
	}
	if src.AmountMinKobo != nil && src.AmountMaxKobo != nil && *src.AmountMinKobo > *src.AmountMaxKobo {
		return ErrInvalidAmount
	}
	if err := lockUserRow(ctx, tx, src.UserID); err != nil {
		return err
	}
	candidates := dedupeFingerprints(src.Fingerprint, src.Fingerprints)
	overlap, err := s.activePayrollSourceOverlap(ctx, tx, src.UserID, src.Provider, candidates, nil)
	if err != nil {
		return err
	}
	if overlap {
		return ErrConflict
	}
	err = tx.QueryRow(ctx, `INSERT INTO payroll_sources
		(user_id, provider, sender_fingerprint, sender_fingerprints, sender_bank, display_name,
		 narration_pattern, amount_min_kobo, amount_max_kobo, is_active)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,true) RETURNING id`,
		src.UserID, src.Provider, src.Fingerprint, candidates, src.SenderBank, src.DisplayName,
		src.NarrationPattern, src.AmountMinKobo, src.AmountMaxKobo).Scan(&src.ID)
	if err != nil {
		if errors.Is(database.MapError(err), database.ErrConflict) {
			return ErrConflict
		}
		return database.MapError(err)
	}
	src.Fingerprints = candidates
	src.IsActive = true
	return nil
}

// DuplicatePayrollSourceGroup is one detected set of ACTIVE payroll
// sources for the same user+provider whose fingerprint form sets overlap
// (the same sender account represented more than once, e.g. minted under
// different HMAC key versions before B17 enforcement). Detection is
// read-only; remediation is an owner/admin decision (deactivate the
// superseded rows — never delete or merge them, so deposit references
// and provenance history stay intact).
type DuplicatePayrollSourceGroup struct {
	UserID        uuid.UUID   `json:"user_id"`
	Provider      string      `json:"provider"`
	SourceIDs     []uuid.UUID `json:"source_ids"`
	SharedForms   []string    `json:"shared_fingerprint_forms"`
	OldestID      uuid.UUID   `json:"oldest_source_id"`
	NewestID      uuid.UUID   `json:"newest_source_id"`
	RecommendedID uuid.UUID   `json:"recommended_keep_source_id"` // newest; deactivate the rest
}

// DetectDuplicatePayrollSources reports every group of active payroll
// sources (per user+provider) whose stored fingerprint form sets
// overlap. Read-only: it changes nothing. Limitation: rows minted before
// migration 00016 carry only their own stored form, so cross-version
// duplicates among those rows are reported only when forms coincide;
// after rotation with retained previous keys, new creations are prevented
// transactionally and cannot deepen the set.
func (s *Service) DetectDuplicatePayrollSources(ctx context.Context, q database.Querier) ([]DuplicatePayrollSourceGroup, error) {
	rows, err := q.Query(ctx, `SELECT id, user_id, provider, sender_fingerprint,
		sender_fingerprints FROM payroll_sources
		WHERE is_active ORDER BY user_id, provider, created_at, id`)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	type srcRow struct {
		id        uuid.UUID
		userID    uuid.UUID
		provider  string
		forms     map[string]bool
		createdIx int
	}
	var ordered []*srcRow
	ix := 0
	for rows.Next() {
		var r srcRow
		var fp string
		var forms []string
		if err := rows.Scan(&r.id, &r.userID, &r.provider, &fp, &forms); err != nil {
			// Scan above consumed 5 cols; created_at handled by ordering only.
			return nil, database.MapError(err)
		}
		r.forms = map[string]bool{}
		for _, f := range dedupeFingerprints(fp, forms) {
			r.forms[f] = true
		}
		r.createdIx = ix
		ix++
		ordered = append(ordered, &r)
	}
	if err := database.MapError(rows.Err()); err != nil {
		return nil, err
	}
	groups := []DuplicatePayrollSourceGroup{}
	// Union-find over overlapping active sources (same user+provider).
	parent := make([]int, len(ordered))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			a, b := ordered[i], ordered[j]
			if a.userID != b.userID || a.provider != b.provider {
				continue
			}
			for f := range a.forms {
				if b.forms[f] {
					union(i, j)
					break
				}
			}
		}
	}
	byRoot := map[int][]*srcRow{}
	var roots []int
	for i, r := range ordered {
		root := find(i)
		if _, ok := byRoot[root]; !ok {
			roots = append(roots, root)
		}
		byRoot[root] = append(byRoot[root], r)
	}
	for _, root := range roots {
		members := byRoot[root]
		if len(members) < 2 {
			continue
		}
		// Shared forms: present in at least two members.
		counts := map[string]int{}
		for _, m := range members {
			for f := range m.forms {
				counts[f]++
			}
		}
		var shared []string
		for f, c := range counts {
			if c >= 2 {
				shared = append(shared, f)
			}
		}
		sortStrings(shared)
		g := DuplicatePayrollSourceGroup{UserID: members[0].userID, Provider: members[0].provider, SharedForms: shared}
		for _, m := range members {
			g.SourceIDs = append(g.SourceIDs, m.id)
		}
		g.OldestID = members[0].id
		g.NewestID = members[len(members)-1].id
		g.RecommendedID = g.NewestID
		groups = append(groups, g)
	}
	return groups, nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// GetPayrollSource loads one source enforcing ownership.
func (s *Service) GetPayrollSource(ctx context.Context, q database.Querier, userID, id uuid.UUID) (*PayrollSource, error) {
	var src PayrollSource
	err := q.QueryRow(ctx, `SELECT id, user_id, provider, sender_fingerprint, sender_fingerprints, sender_bank,
		display_name, narration_pattern, amount_min_kobo, amount_max_kobo, is_active
		FROM payroll_sources WHERE id = $1 AND user_id = $2`, id, userID).
		Scan(&src.ID, &src.UserID, &src.Provider, &src.Fingerprint, &src.Fingerprints, &src.SenderBank,
			&src.DisplayName, &src.NarrationPattern, &src.AmountMinKobo, &src.AmountMaxKobo, &src.IsActive)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrPayrollSourceNotFound
		}
		return nil, database.MapError(err)
	}
	return &src, nil
}

// ---- credit & evidence -----------------------------------------------------

// RecordUnconfirmedCredit records a newly credited deposit in the
// unconfirmed bucket. Idempotent by reference: a replay returns the
// existing entry with created=false and moves no money twice.
// Caller must have credited (or be crediting in this same tx) the wallet;
// this primitive owns only the provenance side. Lock order: deposit ->
// counter.
func (s *Service) RecordUnconfirmedCredit(ctx context.Context, tx pgx.Tx, userID, depositID uuid.UUID, amountKobo int64, reference string) (*Entry, bool, error) {
	if amountKobo <= 0 || reference == "" {
		return nil, false, ErrInvalidAmount
	}
	d, err := s.lockDeposit(ctx, tx, depositID)
	if err != nil {
		return nil, false, err
	}
	if d.UserID != userID {
		return nil, false, ErrOwnership
	}
	if existing, found, err := s.entryByReference(ctx, tx, reference); err != nil {
		return nil, false, err
	} else if found {
		if existing.UserID != userID || existing.Kind != KindCreditUnconfirmed ||
			existing.SalaryDepositID == nil || *existing.SalaryDepositID != depositID ||
			existing.AmountKobo != amountKobo {
			return nil, false, ErrConflict
		}
		return existing, false, nil
	}
	bal, err := s.lockBalances(ctx, tx, userID)
	if err != nil {
		return nil, false, err
	}
	e := &Entry{UserID: userID, SalaryDepositID: &depositID, Kind: KindCreditUnconfirmed,
		Bucket: BucketUnconfirmed, AmountKobo: amountKobo, Reference: reference}
	if err := s.insertEntry(ctx, tx, e); err != nil {
		return nil, false, err
	}
	bal.UnconfirmedUnconsumed += amountKobo
	if err := s.storeBalances(ctx, tx, bal); err != nil {
		return nil, false, err
	}
	return e, true, nil
}

// RecordEvidenceSnapshot stores the provider-reported sender evidence for
// a deposit (fingerprinting the account number when a key is supplied;
// with an empty key no fingerprint is stored). It never classifies by
// itself; a pending_evidence deposit advances to awaiting_confirmation
// with an audit event.
func (s *Service) RecordEvidenceSnapshot(ctx context.Context, tx pgx.Tx, userID, depositID uuid.UUID, snap EvidenceSnapshot, actor string) error {
	d, err := s.lockDeposit(ctx, tx, depositID)
	if err != nil {
		return err
	}
	if d.UserID != userID {
		return ErrOwnership
	}
	if d.Status != ClassPendingEvidence && d.Status != ClassAwaitingConfirm {
		return ErrInvalidTransition
	}
	provider := snap.Provider
	if provider == "" {
		provider = d.Provider
	}
	fp := s.senderKeys.FingerprintCurrent(provider, snap.SenderBank, snap.SenderAccountNumber)
	// B17: persist the full equivalent-form set while the raw account
	// number is available, so a later owner confirmation that creates a
	// payroll source can run the cross-version overlap check. Empty when
	// fingerprinting is unconfigured (existing value preserved below).
	forms := s.senderKeys.AllFingerprints(provider, snap.SenderBank, snap.SenderAccountNumber)
	if forms == nil {
		forms = []string{}
	}
	last4 := AccountLast4(snap.SenderAccountNumber)
	_, err = tx.Exec(ctx, `UPDATE salary_deposits SET
		sender_name = CASE WHEN $3 <> '' THEN $3 ELSE sender_name END,
		sender_bank = CASE WHEN $4 <> '' THEN $4 ELSE sender_bank END,
		sender_account_last4 = CASE WHEN $5 <> '' THEN $5 ELSE sender_account_last4 END,
		sender_fingerprint = CASE WHEN $6 <> '' THEN $6 ELSE sender_fingerprint END,
		sender_fingerprints = CASE WHEN cardinality($8::text[]) > 0 THEN $8::text[] ELSE sender_fingerprints END,
		narration = CASE WHEN $7 <> '' THEN $7 ELSE narration END
		WHERE id = $1 AND user_id = $2`,
		depositID, userID, snap.SenderName, snap.SenderBank, last4, fp, snap.Narration, forms)
	if err != nil {
		return database.MapError(err)
	}
	_ = provider
	if d.Status == ClassPendingEvidence {
		if _, err := tx.Exec(ctx, `UPDATE salary_deposits
			SET classification_status = $3, classification_reason = 'evidence captured'
			WHERE id = $1 AND user_id = $2`, depositID, userID, ClassAwaitingConfirm); err != nil {
			return database.MapError(err)
		}
		return s.writeEvent(ctx, tx, depositID, d.Status, ClassAwaitingConfirm, actor, "evidence snapshot recorded", nil)
	}
	return nil
}

// ---- classification --------------------------------------------------------

// AllocateToIdentified transitions a deposit to salary_eligible and moves
// its unconsumed amount from the unconfirmed bucket to identified
// (covering any pre-existing deficit first). Idempotent by reference.
// payrollSourceID may be nil (owner confirmation without a stored rule);
// when set it must belong to the user and match the deposit's provider.
func (s *Service) AllocateToIdentified(ctx context.Context, tx pgx.Tx, userID, depositID uuid.UUID, payrollSourceID *uuid.UUID, actor, reason, reference string) error {
	if reference == "" {
		return ErrInvalidAmount
	}
	d, err := s.lockDeposit(ctx, tx, depositID)
	if err != nil {
		return err
	}
	if d.UserID != userID {
		return ErrOwnership
	}
	if existing, found, err := s.entryByReference(ctx, tx, reference+":from"); err != nil {
		return err
	} else if found {
		_ = existing
		return nil // already allocated under this reference
	}
	if d.Status == ClassSalaryEligible {
		return ErrInvalidTransition
	}
	if d.Status != ClassPendingEvidence && d.Status != ClassAwaitingConfirm && d.Status != ClassNonSalary {
		return ErrInvalidTransition
	}
	if payrollSourceID != nil {
		src, err := s.GetPayrollSource(ctx, tx, userID, *payrollSourceID)
		if err != nil {
			return err
		}
		if !src.IsActive || src.Provider != d.Provider {
			return ErrInvalidTransition
		}
	}
	bal, err := s.lockBalances(ctx, tx, userID)
	if err != nil {
		return err
	}
	allocatable := d.AmountKobo - d.Consumed - d.Identified
	if allocatable <= 0 {
		return ErrNothingToAllocate
	}
	// Provably-available guards (design §8/D8): allocation can never move
	// more than (a) this deposit's own unconfirmed provenance, nor
	// (b) the unconfirmed counter in aggregate. (a) is what keeps
	// unattributable historical balances — whose funds were never
	// credited through provenance — unconfirmed even when the user's
	// counter legitimately holds other deposits' money.
	if allocatable > bal.UnconfirmedUnconsumed {
		return ErrInsufficientUnconfirmed
	}
	if _, unconfAvail, err := s.bucketAvailable(ctx, tx, d); err != nil {
		return err
	} else if allocatable > unconfAvail {
		return ErrInsufficientUnconfirmed
	}
	cover := bal.Deficit
	if cover > allocatable {
		cover = allocatable
	}
	depID := depositID
	entries := []*Entry{
		{UserID: userID, SalaryDepositID: &depID, PayrollSourceID: payrollSourceID,
			Kind: KindReclassifyFromUnconfirmed, Bucket: BucketUnconfirmed,
			AmountKobo: -allocatable, Reference: reference + ":from"},
	}
	if allocatable-cover > 0 {
		entries = append(entries, &Entry{UserID: userID, SalaryDepositID: &depID, PayrollSourceID: payrollSourceID,
			Kind: KindReclassifyToIdentified, Bucket: BucketIdentified,
			AmountKobo: allocatable - cover, Reference: reference + ":to"})
	}
	if cover > 0 {
		entries = append(entries, &Entry{UserID: userID, SalaryDepositID: &depID, PayrollSourceID: payrollSourceID,
			Kind: KindDeficitCovered, Bucket: BucketDeficit,
			AmountKobo: -cover, Reference: reference + ":cover"})
	}
	for _, e := range entries {
		if err := s.insertEntry(ctx, tx, e); err != nil {
			return err
		}
	}
	bal.UnconfirmedUnconsumed -= allocatable
	bal.IdentifiedUnconsumed += allocatable - cover
	bal.Deficit -= cover
	if err := s.storeBalances(ctx, tx, bal); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE salary_deposits SET
		classification_status = $3, identified_kobo = identified_kobo + $4,
		payroll_source_id = COALESCE($5, payroll_source_id),
		classification_reason = $6, classified_at = now()
		WHERE id = $1 AND user_id = $2`,
		depositID, userID, ClassSalaryEligible, allocatable, payrollSourceID, reason); err != nil {
		return database.MapError(err)
	}
	return s.writeEvent(ctx, tx, depositID, d.Status, ClassSalaryEligible, actor, reason, payrollSourceID)
}

// MarkNonSalary transitions a deposit to non_salary_confirmed. From
// salary_eligible it is permitted only before any consumption (consumed
// provenance is immutable history); the net identified amount (minus any
// deficit-covered portion) moves back to unconfirmed via entries.
func (s *Service) MarkNonSalary(ctx context.Context, tx pgx.Tx, userID, depositID uuid.UUID, actor, reason string) error {
	d, err := s.lockDeposit(ctx, tx, depositID)
	if err != nil {
		return err
	}
	if d.UserID != userID {
		return ErrOwnership
	}
	switch d.Status {
	case ClassNonSalary:
		return nil
	case ClassPendingEvidence, ClassAwaitingConfirm:
		// No bucket movement.
	case ClassSalaryEligible:
		if d.Consumed != 0 {
			return ErrInvalidTransition
		}
		cover, err := s.deficitCoveredForDeposit(ctx, tx, depositID)
		if err != nil {
			return err
		}
		net := d.Identified - cover
		if net < 0 {
			net = 0
		}
		bal, err := s.lockBalances(ctx, tx, userID)
		if err != nil {
			return err
		}
		suffix := fmt.Sprintf("non_salary:%s", depositID)
		if net > 0 {
			depID := depositID
			for _, e := range []*Entry{
				{UserID: userID, SalaryDepositID: &depID, PayrollSourceID: d.PayrollID,
					Kind: KindReclassifyToIdentified, Bucket: BucketIdentified,
					AmountKobo: -net, Reference: suffix + ":ident"},
				{UserID: userID, SalaryDepositID: &depID, PayrollSourceID: d.PayrollID,
					Kind: KindReclassifyFromUnconfirmed, Bucket: BucketUnconfirmed,
					AmountKobo: net, Reference: suffix + ":unconf"},
			} {
				if err := s.insertEntry(ctx, tx, e); err != nil {
					return err
				}
			}
			bal.IdentifiedUnconsumed -= net
			bal.UnconfirmedUnconsumed += net
			if err := s.storeBalances(ctx, tx, bal); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE salary_deposits SET
			classification_status = $3, identified_kobo = 0, consumed_kobo = 0,
			payroll_source_id = NULL, classification_reason = $4, classified_at = now()
			WHERE id = $1 AND user_id = $2`,
			depositID, userID, ClassNonSalary, reason); err != nil {
			return database.MapError(err)
		}
	default:
		return ErrInvalidTransition
	}
	if _, err := tx.Exec(ctx, `UPDATE salary_deposits
		SET classification_status = $2, classification_reason = $3, classified_at = now()
		WHERE id = $1 AND user_id = $4`,
		depositID, ClassNonSalary, reason, userID); err != nil {
		return database.MapError(err)
	}
	return s.writeEvent(ctx, tx, depositID, d.Status, ClassNonSalary, actor, reason, nil)
}

// ---- consumption / restoration / reversal ---------------------------------

// ConsumeInput selects funds for one distribution execution. Exactly one
// scope may be set: DepositID (that deposit only), PayrollSourceID (that
// profile's deposits, FIFO), or neither (all deposits of the bucket,
// FIFO). Bucket is BucketIdentified or BucketUnconfirmed.
type ConsumeInput struct {
	UserID          uuid.UUID
	ExecutionID     *uuid.UUID
	AmountKobo      int64
	Bucket          string
	DepositID       *uuid.UUID
	PayrollSourceID *uuid.UUID
	Reference       string
}

// Consume reserves funds for an execution: it locks candidate deposits
// (ascending scan order), then the provenance counter, verifies bucket
// sufficiency under lock, writes one consumption entry per deposit
// debited, increments each deposit's consumed_kobo, and decrements the
// counter bucket. Idempotent by Reference (per-deposit references are
// derived from it): a replay returns the original consumptions.
func (s *Service) Consume(ctx context.Context, tx pgx.Tx, in ConsumeInput) ([]Consumption, error) {
	if in.AmountKobo <= 0 || in.Reference == "" || in.UserID == uuid.Nil {
		return nil, ErrInvalidAmount
	}
	if in.Bucket != BucketIdentified && in.Bucket != BucketUnconfirmed {
		return nil, ErrInvalidAmount
	}
	// Idempotency probe (read first; deposit locks below serialize races
	// on the same deposits). Entries carry Reference+":"+depositID, so
	// probe by prefix; a concurrent duplicate on another deposit may
	// still surface ErrConflict on insert — retry-safe by contract.
	if existing, err := s.consumptionsByReferencePrefix(ctx, tx, in.Reference); err != nil {
		return nil, err
	} else if len(existing) > 0 {
		return existing, nil
	}

	type candidate struct {
		row                     *depositRow
		identAvail, unconfAvail int64
	}
	var cands []candidate
	addCandidate := func(d *depositRow) error {
		ia, ua, err := s.bucketAvailable(ctx, tx, d)
		if err != nil {
			return err
		}
		avail := ia
		if in.Bucket == BucketUnconfirmed {
			avail = ua
		}
		if avail > 0 {
			cands = append(cands, candidate{row: d, identAvail: ia, unconfAvail: ua})
		}
		return nil
	}
	if in.DepositID != nil {
		d, err := s.lockDeposit(ctx, tx, *in.DepositID)
		if err != nil {
			return nil, err
		}
		if d.UserID != in.UserID {
			return nil, ErrOwnership
		}
		if in.PayrollSourceID != nil && (d.PayrollID == nil || *d.PayrollID != *in.PayrollSourceID) {
			return nil, ErrOwnership
		}
		if d.Status == ClassHeldReversed {
			return nil, ErrInvalidTransition
		}
		if err := addCandidate(d); err != nil {
			return nil, err
		}
	} else {
		q := `SELECT ` + depositCols + ` FROM salary_deposits
			WHERE user_id = $1 AND classification_status <> 'held_reversed'`
		args := []any{in.UserID}
		if in.PayrollSourceID != nil {
			q += ` AND payroll_source_id = $2`
			args = append(args, *in.PayrollSourceID)
		}
		q += ` ORDER BY created_at, id FOR UPDATE`
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return nil, database.MapError(err)
		}
		var locked []*depositRow
		for rows.Next() {
			d, err := scanDepositRow(rows)
			if err != nil {
				rows.Close()
				return nil, database.MapError(err)
			}
			locked = append(locked, d)
		}
		rows.Close()
		if err := database.MapError(rows.Err()); err != nil {
			return nil, err
		}
		for _, d := range locked {
			if err := addCandidate(d); err != nil {
				return nil, err
			}
		}
	}

	bal, err := s.lockBalances(ctx, tx, in.UserID)
	if err != nil {
		return nil, err
	}
	var totalAvail int64
	for _, c := range cands {
		if in.Bucket == BucketIdentified {
			totalAvail += c.identAvail
		} else {
			totalAvail += c.unconfAvail
		}
	}
	// Counter-level sufficiency under lock (deficit gates identified).
	// Identified consumption additionally requires deposit-level
	// availability. Unconfirmed GENERAL consumption may draw on the
	// aggregate historical pool (migration backfill credited the counter
	// without per-deposit entries) via one aggregate entry — never for
	// deposit- or profile-scoped consumption.
	aggregateOK := in.Bucket == BucketUnconfirmed && in.DepositID == nil && in.PayrollSourceID == nil
	if in.Bucket == BucketIdentified {
		if totalAvail < in.AmountKobo || bal.SpendableIdentified() < in.AmountKobo {
			return nil, ErrInsufficientIdentified
		}
	} else {
		if bal.UnconfirmedUnconsumed < in.AmountKobo {
			return nil, ErrInsufficientUnconfirmed
		}
		if totalAvail < in.AmountKobo && !aggregateOK {
			return nil, ErrInsufficientUnconfirmed
		}
	}

	remaining := in.AmountKobo
	var out []Consumption
	kind := KindConsumeIdentified
	if in.Bucket == BucketUnconfirmed {
		kind = KindConsumeUnconfirmed
	}
	for _, c := range cands {
		if remaining <= 0 {
			break
		}
		avail := c.identAvail
		if in.Bucket == BucketUnconfirmed {
			avail = c.unconfAvail
		}
		take := avail
		if take > remaining {
			take = remaining
		}
		if take <= 0 {
			continue
		}
		e := &Entry{UserID: in.UserID, SalaryDepositID: &c.row.ID, PayrollSourceID: c.row.PayrollID,
			SplitExecutionID: in.ExecutionID, Kind: kind, Bucket: in.Bucket,
			AmountKobo: -take, Reference: in.Reference + ":" + c.row.ID.String()}
		if err := s.insertEntry(ctx, tx, e); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE salary_deposits
			SET consumed_kobo = consumed_kobo + $3 WHERE id = $1 AND user_id = $2`,
			c.row.ID, in.UserID, take); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, Consumption{DepositID: c.row.ID, AmountKobo: take, EntryID: e.ID})
		remaining -= take
	}
	if remaining != 0 {
		if !aggregateOK {
			return nil, ErrConflict // unreachable: availability checked under lock
		}
		agg := &Entry{UserID: in.UserID, SplitExecutionID: in.ExecutionID,
			Kind: KindConsumeUnconfirmed, Bucket: BucketUnconfirmed,
			AmountKobo: -remaining, Reference: in.Reference + ":aggregate"}
		if err := s.insertEntry(ctx, tx, agg); err != nil {
			return nil, err
		}
		out = append(out, Consumption{AmountKobo: remaining, EntryID: agg.ID})
		remaining = 0
	}
	if in.Bucket == BucketIdentified {
		bal.IdentifiedUnconsumed -= in.AmountKobo
	} else {
		bal.UnconfirmedUnconsumed -= in.AmountKobo
	}
	if err := s.storeBalances(ctx, tx, bal); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) consumptionsByReferencePrefix(ctx context.Context, q database.Querier, prefix string) ([]Consumption, error) {
	rows, err := q.Query(ctx, `SELECT salary_deposit_id, amount_kobo, id FROM provenance_entries
		WHERE substr(reference, 1, length($1) + 1) = $1 || ':' ORDER BY created_at, id`, prefix)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	var out []Consumption
	for rows.Next() {
		var c Consumption
		var dep *uuid.UUID
		if err := rows.Scan(&dep, &c.AmountKobo, &c.EntryID); err != nil {
			return nil, database.MapError(err)
		}
		if dep != nil {
			c.DepositID = *dep
			c.AmountKobo = -c.AmountKobo
		}
		out = append(out, c)
	}
	return out, database.MapError(rows.Err())
}

// RestoreConsumption reverses one consumption entry in full by writing a
// mirrored restore entry (same deposit, bucket, and payroll profile;
// UNIQUE reference makes double-restore impossible). Returns
// created=false when this reference was already restored.
func (s *Service) RestoreConsumption(ctx context.Context, tx pgx.Tx, consumptionEntryID uuid.UUID, reference string) (*Entry, bool, error) {
	return s.RestoreAmount(ctx, tx, consumptionEntryID, 0, reference)
}

// RestoreAmount reverses exactly amountKobo (0 = full remaining) of one
// consumption entry. Already-restored portions are derived from restore
// entries whose reference ends with ":<consumptionEntryID>" — the
// convention RestoreForExecution and RestoreConsumption callers use.
// Restoring more than the unrestored remainder is a conflict.
func (s *Service) RestoreAmount(ctx context.Context, tx pgx.Tx, consumptionEntryID uuid.UUID, amountKobo int64, reference string) (*Entry, bool, error) {
	if reference == "" {
		return nil, false, ErrInvalidAmount
	}
	var orig Entry
	err := tx.QueryRow(ctx, `SELECT id, user_id, salary_deposit_id, payroll_source_id,
		split_execution_id, kind, bucket, amount_kobo, reference
		FROM provenance_entries WHERE id = $1`, consumptionEntryID).
		Scan(&orig.ID, &orig.UserID, &orig.SalaryDepositID, &orig.PayrollSourceID,
			&orig.SplitExecutionID, &orig.Kind, &orig.Bucket, &orig.AmountKobo, &orig.Reference)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, ErrEntryNotFound
		}
		return nil, false, database.MapError(err)
	}
	if orig.Kind != KindConsumeIdentified && orig.Kind != KindConsumeUnconfirmed {
		return nil, false, ErrInvalidEntryKind
	}
	if orig.SalaryDepositID == nil {
		return nil, false, ErrConflict
	}
	if existing, found, err := s.entryByReference(ctx, tx, reference); err != nil {
		return nil, false, err
	} else if found {
		return existing, false, nil
	}
	if orig.AmountKobo >= 0 {
		return nil, false, ErrConflict
	}
	var alreadyRestored int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
		WHERE kind IN ('restore_identified','restore_unconfirmed')
		  AND reference LIKE '%' || $1`, consumptionEntryID.String()).Scan(&alreadyRestored); err != nil {
		return nil, false, database.MapError(err)
	}
	magnitude := -orig.AmountKobo - alreadyRestored
	if magnitude <= 0 {
		return nil, false, ErrConflict
	}
	if amountKobo > 0 {
		if amountKobo > magnitude {
			return nil, false, ErrConflict
		}
		magnitude = amountKobo
	}
	d, err := s.lockDeposit(ctx, tx, *orig.SalaryDepositID)
	if err != nil {
		return nil, false, err
	}
	if d.UserID != orig.UserID {
		return nil, false, ErrOwnership
	}
	if existing, found, err := s.entryByReference(ctx, tx, reference); err != nil {
		return nil, false, err
	} else if found {
		return existing, false, nil
	}
	bal, err := s.lockBalances(ctx, tx, orig.UserID)
	if err != nil {
		return nil, false, err
	}
	restoreKind := KindRestoreIdentified
	if orig.Bucket == BucketUnconfirmed {
		restoreKind = KindRestoreUnconfirmed
	}
	e := &Entry{UserID: orig.UserID, SalaryDepositID: orig.SalaryDepositID,
		PayrollSourceID: orig.PayrollSourceID, SplitExecutionID: orig.SplitExecutionID,
		Kind: restoreKind, Bucket: orig.Bucket, AmountKobo: magnitude, Reference: reference}
	if err := s.insertEntry(ctx, tx, e); err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE salary_deposits
		SET consumed_kobo = consumed_kobo - $3 WHERE id = $1 AND user_id = $2 AND consumed_kobo >= $3`,
		d.ID, orig.UserID, magnitude); err != nil {
		return nil, false, database.MapError(err)
	}
	if orig.Bucket == BucketIdentified {
		bal.IdentifiedUnconsumed += magnitude
	} else {
		bal.UnconfirmedUnconsumed += magnitude
	}
	if err := s.storeBalances(ctx, tx, bal); err != nil {
		return nil, false, err
	}
	return e, true, nil
}

// ReversalDebit records a provider-confirmed reversal of a deposit's
// credit at the provenance layer: unconsumed amounts debit their bucket,
// already-consumed amounts become deficit (never assumed recoverable).
// The compensating FINANCIAL ledger posting is the caller's job in the
// same tx (10C.2 wiring); this primitive owns only provenance + deficit.
// Returns the deficit created by this call. Idempotent by reference.
func (s *Service) ReversalDebit(ctx context.Context, tx pgx.Tx, userID, depositID uuid.UUID, amountKobo int64, reference, actor, reason string) (int64, error) {
	if amountKobo <= 0 || reference == "" {
		return 0, ErrInvalidAmount
	}
	d, err := s.lockDeposit(ctx, tx, depositID)
	if err != nil {
		return 0, err
	}
	if d.UserID != userID {
		return 0, ErrOwnership
	}
	if existing, found, err := s.entryByReference(ctx, tx, reference+":deficit"); err != nil {
		return 0, err
	} else if found {
		return existing.AmountKobo, nil
	}
	if _, found, err := s.entryByReference(ctx, tx, reference+":ident"); err != nil {
		return 0, err
	} else if found {
		return 0, nil
	}
	if d.Status == ClassHeldReversed {
		return 0, ErrInvalidTransition
	}
	identAvail, unconfAvail, err := s.bucketAvailable(ctx, tx, d)
	if err != nil {
		return 0, err
	}
	bal, err := s.lockBalances(ctx, tx, userID)
	if err != nil {
		return 0, err
	}
	remaining := amountKobo
	takeIdent := identAvail
	if takeIdent > remaining {
		takeIdent = remaining
	}
	remaining -= takeIdent
	takeUnconf := unconfAvail
	if takeUnconf > remaining {
		takeUnconf = remaining
	}
	remaining -= takeUnconf
	deficitCreated := remaining
	depID := depositID
	write := func(kind, bucket string, amt int64, suffix string) error {
		if amt == 0 {
			return nil
		}
		return s.insertEntry(ctx, tx, &Entry{UserID: userID, SalaryDepositID: &depID,
			PayrollSourceID: d.PayrollID, Kind: kind, Bucket: bucket,
			AmountKobo: amt, Reference: reference + suffix})
	}
	if err := write(KindReversalDebit, BucketIdentified, -takeIdent, ":ident"); err != nil {
		return 0, err
	}
	if err := write(KindReversalDebit, BucketUnconfirmed, -takeUnconf, ":unconf"); err != nil {
		return 0, err
	}
	if err := write(KindReversalDebit, BucketDeficit, deficitCreated, ":deficit"); err != nil {
		return 0, err
	}
	bal.IdentifiedUnconsumed -= takeIdent
	bal.UnconfirmedUnconsumed -= takeUnconf
	bal.Deficit += deficitCreated
	if err := s.storeBalances(ctx, tx, bal); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE salary_deposits SET
		classification_status = $3, identified_kobo = consumed_kobo,
		classification_reason = $4, classified_at = now()
		WHERE id = $1 AND user_id = $2`,
		depositID, userID, ClassHeldReversed, reason); err != nil {
		return 0, database.MapError(err)
	}
	if err := s.writeEvent(ctx, tx, depositID, d.Status, ClassHeldReversed, actor, reason, d.PayrollID); err != nil {
		return 0, err
	}
	return deficitCreated, nil
}

// LockBalances ensures and locks the user's provenance counter row.
// Exported for distribution paths that must lock the counter before the
// collection wallet (canonical order, design §5.6).
func (s *Service) LockBalances(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (*Balances, error) {
	return s.lockBalances(ctx, tx, userID)
}

// AvailableForBucket returns entry-derived unconsumed provenance for one
// bucket, optionally scoped to one payroll profile. Identified sums are
// net of deficit coverage already (covered portions never entered the
// identified bucket); callers gate identified spendable by also
// subtracting the locked counter's deficit.
func (s *Service) AvailableForBucket(ctx context.Context, q database.Querier, userID uuid.UUID, bucket string, payrollSourceID *uuid.UUID) (int64, error) {
	query := `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
		WHERE user_id = $1 AND bucket = $2`
	args := []any{userID, bucket}
	if payrollSourceID != nil {
		query += ` AND payroll_source_id = $3`
		args = append(args, *payrollSourceID)
	}
	var sum int64
	if err := q.QueryRow(ctx, query, args...).Scan(&sum); err != nil {
		return 0, database.MapError(err)
	}
	if sum < 0 {
		return 0, ErrConflict
	}
	return sum, nil
}

// DepositConsumedTotal returns a deposit's net provenance consumption
// across buckets (consumptions minus restorations), entry-derived.
func (s *Service) DepositConsumedTotal(ctx context.Context, q database.Querier, depositID uuid.UUID) (int64, error) {
	var sum int64
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
		WHERE salary_deposit_id = $1
		  AND kind IN ('consume_identified','consume_unconfirmed','restore_identified','restore_unconfirmed')`,
		depositID).Scan(&sum)
	if err != nil {
		return 0, database.MapError(err)
	}
	return -sum, nil
}

// ---- reconciliation --------------------------------------------------------

// Report is the outcome of ReconcileProvenance for one user.
type Report struct {
	UserID             uuid.UUID `json:"user_id"`
	CounterIdentified  int64     `json:"counter_identified_kobo"`
	EntryIdentified    int64     `json:"entry_identified_kobo"`
	CounterUnconfirmed int64     `json:"counter_unconfirmed_kobo"`
	EntryUnconfirmed   int64     `json:"entry_unconfirmed_kobo"`
	CounterDeficit     int64     `json:"counter_deficit_kobo"`
	EntryDeficit       int64     `json:"entry_deficit_kobo"`
	// CoveredTotalKobo is the cumulative magnitude of deficit_covered
	// entries (signed negative). Covered funds remain in the wallet but
	// in no bucket, so coverage identity adds them back:
	// (identified + unconfirmed - deficit + covered) == wallet available.
	CoveredTotalKobo int64    `json:"covered_total_kobo"`
	Balanced         bool     `json:"balanced"`
	Drifts           []string `json:"drifts,omitempty"`
}

// ReconcileProvenance recomputes bucket sums from provenance entries and
// compares them with the counter row, and verifies every deposit's
// consumed_kobo against its consumption/restore entries. Read-only.
func (s *Service) ReconcileProvenance(ctx context.Context, q database.Querier, userID uuid.UUID) (*Report, error) {
	rep := &Report{UserID: userID}
	bal, err := s.GetBalances(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	rep.CounterIdentified = bal.IdentifiedUnconsumed
	rep.CounterUnconfirmed = bal.UnconfirmedUnconsumed
	rep.CounterDeficit = bal.Deficit

	rows, err := q.Query(ctx, `SELECT bucket, COALESCE(SUM(amount_kobo),0)
		FROM provenance_entries WHERE user_id = $1 GROUP BY bucket`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var bucket string
		var sum int64
		if err := rows.Scan(&bucket, &sum); err != nil {
			return nil, database.MapError(err)
		}
		switch bucket {
		case BucketIdentified:
			rep.EntryIdentified = sum
		case BucketUnconfirmed:
			rep.EntryUnconfirmed = sum
		case BucketDeficit:
			rep.EntryDeficit = sum
		}
	}
	if err := database.MapError(rows.Err()); err != nil {
		return nil, err
	}
	var coveredSum int64
	if err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
		WHERE user_id = $1 AND kind = 'deficit_covered'`, userID).Scan(&coveredSum); err != nil {
		return nil, database.MapError(err)
	}
	rep.CoveredTotalKobo = -coveredSum

	if rep.CounterIdentified != rep.EntryIdentified {
		rep.Drifts = append(rep.Drifts, fmt.Sprintf("identified counter %d != entries %d", rep.CounterIdentified, rep.EntryIdentified))
	}
	if rep.CounterUnconfirmed != rep.EntryUnconfirmed {
		rep.Drifts = append(rep.Drifts, fmt.Sprintf("unconfirmed counter %d != entries %d", rep.CounterUnconfirmed, rep.EntryUnconfirmed))
	}
	if rep.CounterDeficit != rep.EntryDeficit {
		rep.Drifts = append(rep.Drifts, fmt.Sprintf("deficit counter %d != entries %d", rep.CounterDeficit, rep.EntryDeficit))
	}

	// Per-deposit consumed_kobo vs entries.
	drows, err := q.Query(ctx, `SELECT id, consumed_kobo FROM salary_deposits WHERE user_id = $1`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	type depConsumed struct {
		id       uuid.UUID
		recorded int64
	}
	var deps []depConsumed
	for drows.Next() {
		var dc depConsumed
		if err := drows.Scan(&dc.id, &dc.recorded); err != nil {
			drows.Close()
			return nil, database.MapError(err)
		}
		deps = append(deps, dc)
	}
	drows.Close()
	if err := database.MapError(drows.Err()); err != nil {
		return nil, err
	}
	for _, dc := range deps {
		var net int64
		err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
			WHERE salary_deposit_id = $1
			  AND kind IN ('consume_identified','consume_unconfirmed','restore_identified','restore_unconfirmed')`,
			dc.id).Scan(&net)
		if err != nil {
			return nil, database.MapError(err)
		}
		if dc.recorded != -net {
			rep.Drifts = append(rep.Drifts, fmt.Sprintf("deposit %s consumed %d != entries %d", dc.id, dc.recorded, -net))
		}
	}
	rep.Balanced = len(rep.Drifts) == 0
	return rep, nil
}
