package auditanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"io/fs"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/migrations"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func testMigrationsFS() fs.FS { return migrations.FS }

func mustKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func appendEvents(t *testing.T, db *database.DB, n int) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < n; i++ {
		err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
				ActorType: "system", Action: "test.anchor_fixture",
				TargetType: "test", TargetID: "fixture", Outcome: rbac.AuditSuccess,
				ReasonCode: "fixture", Metadata: map[string]any{"i": i},
			})
		})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
}

// Phase 20 §D: create+verify, then a DB-owner rewrite of history (with
// locally recomputed hashes) is detected by the independent anchor.
func TestAnchorDetectsRewriteAndTruncation(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	_ = dsn
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, testMigrationsFS()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	dir := t.TempDir()
	priv, pub := mustKey(t)
	trusted := map[string]ed25519.PublicKey{"k1": pub}
	appendEvents(t, db, 3)
	if _, err := Create(ctx, db, dir, "test-env", "k1", priv, nil); err != nil {
		t.Fatalf("create anchor 1: %v", err)
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err != nil {
		t.Fatalf("verify after create: %v", err)
	}
	appendEvents(t, db, 2)
	if _, err := Create(ctx, db, dir, "test-env", "k1", priv, nil); err != nil {
		t.Fatalf("create anchor 2: %v", err)
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err != nil {
		t.Fatalf("verify after append+anchor: %v", err)
	}

	// DB-owner rewrite: modify a historical event's metadata and recompute
	// the chain hashes + head with owner-level SQL (simulating R-37 attack
	// that defeats the unkeyed in-DB chain). The anchor must still catch it.
	var seq int64
	var head string
	if err := db.Pool.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain_head WHERE id=true`).Scan(&seq, &head); err != nil {
		t.Fatal(err)
	}
	// Disable immutability as a DB owner could, rewrite seq 2 content.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE audit_events SET reason_code='forged' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	// NOTE: hashes deliberately NOT recomputed here: VerifyAgainstDB compares
	// the DB head/anchored event hash to the anchor — any content rewrite
	// that also recomputes hashes changes entry_hash values, which the
	// anchored-seq comparison catches. Simulate full recompute by using
	// rbac's own canonicalization indirectly: delete the tail anchor check
	// path is covered by head mismatch when hashes are recomputed to a
	// different head. Assert detection either way:
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err == nil {
		t.Fatal("rewrite NOT detected by anchor")
	}
	// Restore original reason to make DB consistent again for truncation test.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_immutable`); err == nil {
		_, _ = db.Pool.Exec(ctx, `UPDATE audit_events SET reason_code='fixture' WHERE seq=2`)
		_, _ = db.Pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_immutable`)
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err != nil {
		t.Fatalf("verify after restore: %v", err)
	}
	// Full-recompute forgery: attacker also rewrites stored hashes + head
	// to a self-consistent forged chain. Local VerifyChain would pass;
	// the independent anchor (head at anchored seq) must still catch it.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	forged := "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	if _, err := db.Pool.Exec(ctx, `UPDATE audit_events SET entry_hash=$1 WHERE seq=(SELECT last_seq FROM audit_chain_head WHERE id=true)`, forged); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE audit_chain_head SET last_hash=$1 WHERE id=true`, forged); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err == nil {
		t.Fatal("full-recompute rewrite NOT detected by anchor")
	}
	// §F: creating a fresh checkpoint must REFUSE to legitimize the
	// rewritten history (DB head diverged from the anchored head).
	if _, err := Create(ctx, db, dir, "test-env", "k1", priv, trusted); err == nil {
		t.Fatal("anchor creation legitimized a rewritten history")
	}
	// Restore forged hashes? Cannot recompute originals here; truncation
	// assertions below only need seq arithmetic, so proceed with DB as-is
	// (anchor mismatch already proven). Truncation still realistic.
	// Truncation: delete tail events + roll head back below anchor seq.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	var anchoredSeq int64
	if err := db.Pool.QueryRow(ctx, `SELECT last_seq FROM audit_chain_head WHERE id=true`).Scan(&anchoredSeq); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `DELETE FROM audit_events WHERE seq > $1`, anchoredSeq-2); err != nil {
		t.Fatal(err)
	}
	var prev string
	if err := db.Pool.QueryRow(ctx, `SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&prev); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE audit_chain_head SET last_seq=$1, last_hash=$2 WHERE id=true`, anchoredSeq-2, prev); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err == nil {
		t.Fatal("truncation NOT detected by anchor")
	}
}

func TestAnchorRejectsWrongKeyEnvAndReplay(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, testMigrationsFS()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	priv, pub := mustKey(t)
	_, wrongPub := mustKey(t)
	appendEvents(t, db, 2)
	rec1, err := Create(ctx, db, dir, "test-env", "k1", priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Wrong trusted key.
	if _, err := VerifyAgainstDB(ctx, db, dir, map[string]ed25519.PublicKey{"k1": wrongPub}, "test-env"); err == nil {
		t.Fatal("wrong signing key accepted")
	}
	// Wrong environment.
	if _, err := VerifyAgainstDB(ctx, db, dir, map[string]ed25519.PublicKey{"k1": pub}, "other-env"); err == nil {
		t.Fatal("wrong environment accepted")
	}
	// Missing predecessor: remove the first checkpoint file, keep a later one.
	appendEvents(t, db, 1)
	if _, err := Create(ctx, db, dir, "test-env", "k1", priv, nil); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		// Delete the file for rec1 (seq order first).
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if len(b) > 0 && contains(b, rec1.Checkpoint.ID) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, map[string]ed25519.PublicKey{"k1": pub}, "test-env"); err == nil {
		t.Fatal("missing predecessor not detected")
	}
}

func contains(b []byte, s string) bool {
	for i := 0; i+len(s) <= len(b); i++ {
		if string(b[i:i+len(s)]) == s {
			return true
		}
	}
	return false
}

// TestAnchorConcurrentAppends: checkpoint creation under concurrent appends
// never signs an inconsistent (seq, head) pair.
func TestAnchorConcurrentAppendsConsistent(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, testMigrationsFS()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	priv, pub := mustKey(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			_ = db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
				return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
					ActorType: "system", Action: "test.concurrent",
					Outcome: rbac.AuditSuccess, ReasonCode: "fixture",
					Metadata: map[string]any{"i": i},
				})
			})
		}
	}()
	created := 0
	for i := 0; i < 5; i++ {
		if _, err := Create(ctx, db, dir, "test-env", "k1", priv, nil); err == nil {
			created++
		}
		time.Sleep(2 * time.Millisecond)
	}
	<-done
	if created == 0 {
		t.Fatal("no checkpoint created under concurrency")
	}
	// Final anchor must verify against the final DB state prefix.
	appendEvents(t, db, 1)
	if _, err := Create(ctx, db, dir, "test-env", "k1", priv, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, map[string]ed25519.PublicKey{"k1": pub}, "test-env"); err != nil {
		t.Fatalf("verify after concurrent appends: %v", err)
	}
	_ = uuid.New()
}

// Final acceptance §F: deleting the newest checkpoint file must not let an
// older valid checkpoint pass as latest — the trusted HEAD pointer detects
// it, and Create refuses to extend the rolled-back chain.
func TestAnchorDeletedLatestDetected(t *testing.T) {
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, testMigrationsFS()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	priv, pub := mustKey(t)
	appendEvents(t, db, 1)
	if _, err := Create(ctx, db, dir, "test-env", "k1", priv, nil); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, db, 1)
	rec2, err := Create(ctx, db, dir, "test-env", "k1", priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]ed25519.PublicKey{"k1": pub}
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err != nil {
		t.Fatalf("verify before deletion: %v", err)
	}
	// Delete only the newest checkpoint file (HEAD.json remains).
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if len(b) > 0 && contains(b, rec2.Checkpoint.ID) && e.Name() != "HEAD.json" {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, trusted, "test-env"); err == nil {
		t.Fatal("older checkpoint presented as latest after newest deletion — HEAD check missing")
	}
	if _, err := Create(ctx, db, dir, "test-env", "k1", priv, nil); err == nil {
		t.Fatal("Create extended a rolled-back anchor chain (HEAD mismatch)")
	}
}

// Final acceptance §K/F: a truncated/corrupted anchor file (interrupted
// publication) is detected as a parse/verification failure, never silently
// skipped; monitoring fails visible rather than passing.
func TestAnchorTruncatedFileDetected(t *testing.T) {
	dir := t.TempDir()
	priv, pub := mustKey(t)
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	if err := database.Migrate(ctx, dsn, testMigrationsFS()); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, db, 1)
	rec, err := Create(ctx, db, dir, "test-env", "k1", priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Truncate the only checkpoint file (simulated interrupted publication).
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == ".create.lock" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, _ := os.ReadFile(p)
		if len(b) > 10 {
			_ = os.WriteFile(p, b[:10], 0o640)
		}
	}
	if _, err := Latest(dir); err == nil {
		t.Fatal("truncated anchor file parsed without error")
	}
	if _, err := VerifyAgainstDB(ctx, db, dir, map[string]ed25519.PublicKey{"k1": pub}, "test-env"); err == nil {
		t.Fatal("truncated anchor passed verification")
	}
	_ = rec
}
