// Package recovery is the Phase 20 fail-closed recovery quarantine gate.
//
// A restored (or newly upgraded) database starts quarantined. While
// quarantined, financial execution (payout submission, deposit credit,
// salary distribution, scheduler-driven execution, financial worker jobs)
// is refused; inspection, evidence collection, integrity monitoring and
// reconciliation queries remain available. The gate fails closed: a missing
// recovery_state row or any read error is treated as quarantined.
//
// Quarantine can be SET only by the migrator-owned recovery_set_quarantine
// function (restore tooling, before traffic) and CLEARED only by
// recovery_clear (distinct maker/checker + evidence digest, epoch-bound).
// Runtime roles hold SELECT only on recovery_state; there is deliberately
// no HTTP clearance endpoint and no force-resume path.
package recovery

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
)

// ErrQuarantined is returned when a financial execution path is attempted
// while the database is in recovery quarantine.
var ErrQuarantined = errors.New("recovery quarantine: financial execution suspended pending verified recovery clearance")

// State is a point-in-time read of the recovery boundary.
type State struct {
	Epoch        int64
	Quarantined  bool
	BackupDigest string
	Clearances   int
}

// Gate checks the recovery boundary against a database.
type Gate struct {
	db *database.DB
	// Optional deployment-side activation boundary (final acceptance §A).
	// When activationFile is set, State() additionally requires a valid
	// signed activation record matching the DB epoch/digest/env; any
	// absence or mismatch reads as quarantined (fail closed).
	activationFile string
	activationPub  ed25519.PublicKey
	activationEnv  string
}

// NewGate builds a gate over db (nil db disables the gate for pure unit
// tests that construct services directly; production wiring in
// internal/app always supplies a real pool).
func NewGate(db *database.DB) *Gate { return &Gate{db: db} }

// WithActivation installs the signed deployment-side activation boundary.
// pub may be nil only when file is empty (dev/test DB-only mode, which
// production config validation forbids — see config.Load).
func (g *Gate) WithActivation(file string, pub ed25519.PublicKey, envID string) *Gate {
	g.activationFile = file
	g.activationPub = pub
	g.activationEnv = envID
	return g
}

// State reads the current recovery state. A missing row (pre-00031 database
// that has not been migrated, or a truncated fixture) is reported as
// quarantined at epoch 0 — fail closed, never silently normal. A nil-gate
// receiver reports the zero State with no error (unit-test construction).
func (g *Gate) State(ctx context.Context) (State, error) {
	if g == nil || g.db == nil {
		return State{}, nil
	}
	var st State
	err := g.db.Pool.QueryRow(ctx, `SELECT epoch, quarantined, backup_digest FROM recovery_state WHERE id = true`).
		Scan(&st.Epoch, &st.Quarantined, &st.BackupDigest)
	if err != nil {
		return State{Quarantined: true}, fmt.Errorf("%w (state unreadable, failing closed: %v)", ErrQuarantined, err)
	}
	var n int
	if err := g.db.Pool.QueryRow(ctx, `SELECT count(*) FROM recovery_clearances`).Scan(&n); err == nil {
		st.Clearances = n
	}
	// Independent activation boundary: the DB's own cleared flag is NOT
	// sufficient evidence after a rollback. Require a current, correctly
	// signed deployment-side activation record for this exact
	// epoch/backup/env. Any failure reads as quarantined (fail closed).
	if g.activationFile != "" {
		rec, aerr := ReadActivationFile(g.activationFile, g.activationPub)
		if aerr != nil {
			st.Quarantined = true
			return st, nil
		}
		if rec.Epoch != st.Epoch || rec.BackupDigest != st.BackupDigest || (g.activationEnv != "" && rec.EnvID != g.activationEnv) {
			st.Quarantined = true
		}
	}
	return st, nil
}

// RequireFinancialAllowed returns ErrQuarantined unless the database is in
// the normal (cleared) state. Used at every financial execution origin:
// payout submission, deposit credit, salary execution, scheduler runs.
func (g *Gate) RequireFinancialAllowed(ctx context.Context) error {
	st, err := g.State(ctx)
	if err != nil {
		return err
	}
	if st.Quarantined {
		return ErrQuarantined
	}
	return nil
}

// RequireFinancialAllowedTx is the in-transaction linearization check
// (final acceptance §D). It takes a shared transaction-scoped advisory
// lock on the recovery boundary inside the caller's financial
// transaction, then reads recovery_state. recovery_set_quarantine and
// recovery_clear take the same advisory lock exclusively as their first
// step, so a financial mutation either commits entirely before a
// concurrent quarantine activation (linearized before it) or blocks
// until activation commits and then observes quarantined=true and
// aborts. An advisory lock is used instead of SELECT FOR SHARE on
// recovery_state because row-locking clauses require UPDATE privilege,
// which restricted runtime roles deliberately do not hold (granting it
// would let them flip the flag directly); advisory locks need no table
// privilege. A pool-level check before BEGIN cannot provide this
// guarantee — quarantine could commit between the check and the
// financial commit. Callers must invoke this after worker fencing (jobs
// row first in lock order) and before any financial mutation in the
// transaction. No database transaction is held across an external
// provider call: the pre-submission fence transaction is the
// linearization point for the provider call that follows it.
func (g *Gate) RequireFinancialAllowedTx(ctx context.Context, q database.Querier) error {
	if g == nil || g.db == nil {
		return nil
	}
	if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('paysplit-recovery-boundary', 0))`); err != nil {
		return fmt.Errorf("%w (recovery boundary lock failed, failing closed: %v)", ErrQuarantined, err)
	}
	var epoch int64
	var quarantined bool
	var digest string
	err := q.QueryRow(ctx, `SELECT epoch, quarantined, backup_digest FROM recovery_state WHERE id = true`).
		Scan(&epoch, &quarantined, &digest)
	if err != nil {
		return fmt.Errorf("%w (state unreadable in tx, failing closed: %v)", ErrQuarantined, err)
	}
	if quarantined {
		return ErrQuarantined
	}
	if g.activationFile != "" {
		rec, aerr := ReadActivationFile(g.activationFile, g.activationPub)
		if aerr != nil {
			return ErrQuarantined
		}
		if rec.Epoch != epoch || rec.BackupDigest != digest || (g.activationEnv != "" && rec.EnvID != g.activationEnv) {
			return ErrQuarantined
		}
	}
	return nil
}

// FinancialJobTypes are the worker job types that move money or credit
// balances. While quarantined the runner defers them (attempt-preserving)
// instead of failing them; all other job types (integrity monitoring,
// notifications, verification reads) continue.
var FinancialJobTypes = map[string]bool{
	"process_payout":          true,
	"process_salary_deposit":  true,
	"classify_salary_deposit": true,
	"process_webhook":         true,
	"process_monnify_webhook": true,
	"run_schedule":            true,
}

// IsFinancialJob reports whether a job type is gated by quarantine.
func IsFinancialJob(jobType string) bool { return FinancialJobTypes[jobType] }

// SetQuarantine is the restore-tooling entry point (migrator credentials
// only in real deployments; the SECURITY DEFINER function enforces the
// boundary in the database). It bumps the epoch, invalidates restored
// execution authority, and returns the new epoch.
func SetQuarantine(ctx context.Context, db *database.DB, backupDigest string) (int64, error) {
	var epoch int64
	err := db.Pool.QueryRow(ctx, `SELECT recovery_set_quarantine($1)`, backupDigest).Scan(&epoch)
	if err != nil {
		return 0, fmt.Errorf("recovery_set_quarantine: %w", err)
	}
	return epoch, nil
}

// Clear is the maker-checker clearance entry point (operator CLI with
// migrator credentials). maker != checker and a non-empty evidence digest
// (hash of the reconciliation/verification report) are enforced by the
// database function; the CLI additionally writes the protected audit event.
func Clear(ctx context.Context, db *database.DB, epoch int64, evidenceDigest string, maker, checker uuid.UUID) error {
	if _, err := db.Pool.Exec(ctx, `SELECT recovery_clear($1, $2, $3, $4)`, epoch, evidenceDigest, maker, checker); err != nil {
		return fmt.Errorf("recovery_clear: %w", err)
	}
	return nil
}
