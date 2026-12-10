package recovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/migrations"
	"github.com/google/uuid"
)

// Phase 20: genesis state after 00031 is quarantined (fail-closed), the gate
// reflects set/clear transitions, and stale/replayed clearances are refused.
func TestGateLifecycle(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	g := NewGate(db)
	st, err := g.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Quarantined || st.Epoch != 0 {
		t.Fatalf("genesis state=%+v, want quarantined epoch 0", st)
	}
	if err := g.RequireFinancialAllowed(ctx); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("RequireFinancialAllowed genesis err=%v, want ErrQuarantined", err)
	}
	epoch, err := SetQuarantine(ctx, db, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("set quarantine: %v", err)
	}
	if epoch != 1 {
		t.Fatalf("epoch=%d, want 1 after set", epoch)
	}
	mk, ck := uuid.New(), uuid.New()
	if err := Clear(ctx, db, epoch, "evidence", mk, mk); err == nil {
		t.Fatal("same-actor clearance accepted")
	}
	if err := Clear(ctx, db, epoch+1, "evidence", mk, ck); err == nil {
		t.Fatal("future-epoch clearance accepted")
	}
	if err := Clear(ctx, db, epoch, "", mk, ck); err == nil {
		t.Fatal("empty-evidence clearance accepted")
	}
	if err := Clear(ctx, db, epoch, strings.Repeat("cd", 32), mk, ck); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if err := g.RequireFinancialAllowed(ctx); err != nil {
		t.Fatalf("after clearance err=%v, want nil", err)
	}
	if err := Clear(ctx, db, epoch, strings.Repeat("cd", 32), mk, ck); err == nil {
		t.Fatal("replayed clearance accepted")
	}
	// Second quarantine bumps epoch again; old clearances stay stale.
	epoch2, err := SetQuarantine(ctx, db, strings.Repeat("ef", 32))
	if err != nil || epoch2 != 2 {
		t.Fatalf("second quarantine epoch=%d err=%v, want 2", epoch2, err)
	}
	if err := Clear(ctx, db, epoch, strings.Repeat("cd", 32), mk, ck); err == nil {
		t.Fatal("stale-epoch clearance after re-quarantine accepted")
	}
}

// Phase 20 §H: recovery_set_quarantine makes restored execution authority
// unusable (bulk expiry) while preserving the rows as history.
func TestSetQuarantineExpiresRestoredAuthority(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Fixtures: a user + pending approval, unused recovery code, completed
	// step-up evidence, outstanding enrollment grant.
	uid := uuid.New()
	if _, err := db.Pool.Exec(ctx, `INSERT INTO users (id, email, password_hash, first_name, last_name, status, role)
		VALUES ($1, 'phase20-quarantine-fixture@example.com', 'x', 'P20', 'Fixture', 'active', 'user')`, uid); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO approval_intents (operation_type, policy_version, maker_id, intent_hash, idempotency_key, expires_at)
		VALUES ('test.op', 1, $1, 'hash1', 'idem1', now()+interval '1 hour')`, uid); err != nil {
		t.Fatalf("seed intent: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1, 'codehash1')`, uid); err != nil {
		t.Fatalf("seed recovery code: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO stepup_challenges (user_id, session_id, purpose, challenge_hash, completed_at, expires_at)
		VALUES ($1, $2, 'test', 'chal1', now(), now()+interval '1 hour')`, uid, uuid.New()); err != nil {
		t.Fatalf("seed stepup: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO mfa_enrollment_grants (user_id, privilege_class, token_hash, expires_at)
		VALUES ($1, 'privileged', 'granthash1', now()+interval '1 hour')`, uid); err != nil {
		t.Fatalf("seed grant: %v", err)
	}
	if _, err := SetQuarantine(ctx, db, strings.Repeat("ab", 32)); err != nil {
		t.Fatalf("set quarantine: %v", err)
	}
	var intentState string
	if err := db.Pool.QueryRow(ctx, `SELECT state FROM approval_intents WHERE intent_hash='hash1'`).Scan(&intentState); err != nil || intentState != "EXPIRED" {
		t.Fatalf("intent state=%q err=%v, want EXPIRED (history kept, authority dead)", intentState, err)
	}
	var codeUsed bool
	if err := db.Pool.QueryRow(ctx, `SELECT used_at IS NOT NULL FROM user_recovery_codes WHERE code_hash='codehash1'`).Scan(&codeUsed); err != nil || !codeUsed {
		t.Fatalf("recovery code consumed=%v err=%v, want true", codeUsed, err)
	}
	var evidenceConsumed bool
	if err := db.Pool.QueryRow(ctx, `SELECT evidence_consumed_at IS NOT NULL FROM stepup_challenges WHERE challenge_hash='chal1'`).Scan(&evidenceConsumed); err != nil || !evidenceConsumed {
		t.Fatalf("stepup evidence consumed=%v err=%v, want true", evidenceConsumed, err)
	}
	var grantConsumed bool
	if err := db.Pool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM mfa_enrollment_grants WHERE token_hash='granthash1'`).Scan(&grantConsumed); err != nil || !grantConsumed {
		t.Fatalf("enrollment grant consumed=%v err=%v, want true", grantConsumed, err)
	}
}

// Final acceptance §A: a restored OLD cleared snapshot must not authorize
// execution. The gate requires a current signed activation record bound to
// the DB's epoch + backup digest + environment; DB-self-attested cleared
// state alone is insufficient.
func TestActivationBoundaryBlocksRestoredClearedSnapshot(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	actPath := filepath.Join(t.TempDir(), "activation.json")
	digest1 := strings.Repeat("ab", 32)
	// Genesis (quarantined epoch0) -> quarantine epoch1 -> clear epoch1.
	if _, err := SetQuarantine(ctx, db, digest1); err != nil {
		t.Fatal(err)
	}
	mk, ck := uuid.New(), uuid.New()
	if err := Clear(ctx, db, 1, strings.Repeat("cd", 32), mk, ck); err != nil {
		t.Fatal(err)
	}
	g := NewGate(db).WithActivation(actPath, pub, "test-env")
	// No activation file yet: DB says cleared, gate must still block.
	if err := g.RequireFinancialAllowed(ctx); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("missing activation file err=%v, want ErrQuarantined", err)
	}
	// Correct activation for epoch1/digest1 unlocks.
	rec := SignActivation(ActivationRecord{Epoch: 1, BackupDigest: digest1, EvidenceDigest: strings.Repeat("cd", 32), EnvID: "test-env"}, priv)
	if err := WriteActivationFile(actPath, rec); err != nil {
		t.Fatal(err)
	}
	if err := g.RequireFinancialAllowed(ctx); err != nil {
		t.Fatalf("matching activation err=%v, want nil", err)
	}
	// Advance the real world: quarantine epoch2 + clear epoch2 + activation2.
	digest2 := strings.Repeat("ef", 32)
	if _, err := SetQuarantine(ctx, db, digest2); err != nil {
		t.Fatal(err)
	}
	if err := Clear(ctx, db, 2, strings.Repeat("12", 32), mk, ck); err != nil {
		t.Fatal(err)
	}
	rec2 := SignActivation(ActivationRecord{Epoch: 2, BackupDigest: digest2, EvidenceDigest: strings.Repeat("12", 32), EnvID: "test-env"}, priv)
	if err := WriteActivationFile(actPath, rec2); err != nil {
		t.Fatal(err)
	}
	if err := g.RequireFinancialAllowed(ctx); err != nil {
		t.Fatalf("epoch2 activation err=%v, want nil", err)
	}
	// Simulate restoring the OLD cleared snapshot (epoch1, cleared) into the
	// live DB while the activation record stays at epoch2: must block.
	if _, err := db.Pool.Exec(ctx, `UPDATE recovery_state SET epoch=1, quarantined=false, backup_digest=$1 WHERE id=true`, digest1); err != nil {
		t.Fatal(err)
	}
	if err := g.RequireFinancialAllowed(ctx); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("restored old cleared snapshot err=%v, want ErrQuarantined (activation mismatch)", err)
	}
	// Wrong-environment activation also blocks.
	badEnv := SignActivation(ActivationRecord{Epoch: 1, BackupDigest: digest1, EvidenceDigest: "x", EnvID: "other-env"}, priv)
	if err := WriteActivationFile(actPath, badEnv); err != nil {
		t.Fatal(err)
	}
	if err := g.RequireFinancialAllowed(ctx); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("wrong-env activation err=%v, want ErrQuarantined", err)
	}
	// Forged signature (other key) blocks.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	forged := SignActivation(ActivationRecord{Epoch: 1, BackupDigest: digest1, EvidenceDigest: "x", EnvID: "test-env"}, otherPriv)
	if err := WriteActivationFile(actPath, forged); err != nil {
		t.Fatal(err)
	}
	if err := g.RequireFinancialAllowed(ctx); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("forged activation err=%v, want ErrQuarantined", err)
	}
	// Missing file entirely blocks.
	_ = os.Remove(actPath)
	if err := g.RequireFinancialAllowed(ctx); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("deleted activation file err=%v, want ErrQuarantined", err)
	}
}

// Final acceptance §D race 1/2/10: the in-tx FOR SHARE check linearizes
// against concurrent quarantine activation. A transaction holding the
// check blocks activation until it commits (mutation linearizes first);
// after activation commits, the check observes quarantined and aborts.
func TestFinancialAllowedTxLinearizesAgainstQuarantine(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	g := NewGate(db)
	// Clear genesis so tx checks pass initially.
	if _, err := SetQuarantine(ctx, db, strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	mk, ck := uuid.New(), uuid.New()
	if err := Clear(ctx, db, 1, strings.Repeat("cd", 32), mk, ck); err != nil {
		t.Fatal(err)
	}
	// Tx1 holds FOR SHARE; quarantine activation in another goroutine must block.
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.RequireFinancialAllowedTx(ctx, tx); err != nil {
		t.Fatalf("in-tx check while cleared err=%v, want nil", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := SetQuarantine(ctx, db, strings.Repeat("ef", 32))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("quarantine activation completed (%v) while financial tx held FOR SHARE — linearization broken", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("quarantine after commit: %v", err)
	}
	// Now quarantined: a fresh in-tx check aborts.
	tx2, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(ctx)
	if err := g.RequireFinancialAllowedTx(ctx, tx2); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("in-tx check after activation err=%v, want ErrQuarantined", err)
	}
}

// Final acceptance §C: running jobs lose their claim at quarantine-set —
// status queued, claim cleared, fencing token bumped (stale worker dead).
func TestSetQuarantineResetsRunningJobClaims(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var jobID uuid.UUID
	err := db.Pool.QueryRow(ctx, `INSERT INTO jobs (type, status, locked_by, fencing_token, lease_expires_at)
		VALUES ('process_payout', 'running', 'stale-worker', 7, now() + interval '5 minutes')
		RETURNING id`).Scan(&jobID)
	if err != nil {
		t.Fatalf("seed running job: %v", err)
	}
	if _, err := SetQuarantine(ctx, db, strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	var status string
	var lockedBy *string
	var token int64
	if err := db.Pool.QueryRow(ctx, `SELECT status, locked_by, fencing_token FROM jobs WHERE id=$1`, jobID).
		Scan(&status, &lockedBy, &token); err != nil {
		t.Fatal(err)
	}
	if status != "queued" || lockedBy != nil || token != 8 {
		t.Fatalf("job after quarantine status=%s locked_by=%v token=%d, want queued/null/8", status, lockedBy, token)
	}
}

// Phase 20: a database without recovery_state (pre-00031, unmigrated) fails
// closed through the gate.
func TestGateMissingStateFailsClosed(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	g := NewGate(db)
	if err := g.RequireFinancialAllowed(context.Background()); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("missing-state err=%v, want ErrQuarantined (fail closed)", err)
	}
}
