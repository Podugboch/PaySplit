// Package auditanchor implements independently verifiable audit-chain
// checkpoints (Phase 20, R-37).
//
// A checkpoint binds (environment, sequence, chain-head hash, timestamp,
// key id, previous-checkpoint hash) under an Ed25519 signature from a key
// that lives OUTSIDE the ordinary API/worker runtime credential boundary
// (operator CLI only — cmd/audit-anchor). Checkpoints are stored as
// append-only files in a directory the database cannot rewrite; the
// database holds no authoritative anchor copy. Verification detects, for
// the anchored prefix: historical rewrite (hash recomputation changes the
// head at an anchored seq), truncation (DB head behind the anchor), replay
// (hash-link break), wrong-environment substitution, and wrong-signer
// forgery. The unanchored tail beyond the latest checkpoint is explicitly
// NOT independently protected.
package auditanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	// Domain separation prefix for checkpoint canonicalization.
	domainPrefix = "paysplit-audit-anchor/v1\n"
	// GenesisPrev is the previous-hash value of the first checkpoint.
	GenesisPrev = "GENESIS"
	// Version is the current checkpoint format version.
	Version = 1
)

// Checkpoint is the signed audit anchor statement.
type Checkpoint struct {
	Version   int       `json:"version"`
	EnvID     string    `json:"env_id"`
	ID        string    `json:"id"`
	Seq       int64     `json:"seq"`
	HeadHash  string    `json:"head_hash"`
	Timestamp time.Time `json:"timestamp"`
	KeyID     string    `json:"key_id"`
	PrevHash  string    `json:"prev_hash"`
}

// Record is a stored checkpoint plus its Ed25519 signature (base64 in JSON
// via []byte encoding).
type Record struct {
	Checkpoint Checkpoint `json:"checkpoint"`
	Signature  []byte     `json:"signature"`
}

// HeadRecord is the trusted latest-checkpoint pointer (HEAD.json in the
// anchor dir), rewritten atomically by every successful Create. It binds
// verification to the newest checkpoint the signer ever published: deleting
// the newest checkpoint file(s) while leaving HEAD behind — presenting an
// older valid checkpoint as "latest" — is detected as a mismatch, and a
// missing HEAD with checkpoints present fails closed. Residual (stated):
// an attacker who deletes BOTH the newest checkpoint and HEAD.json can
// still roll the local fixture back; genuine protection needs the HEAD
// record (or the whole store) under independent custody (R-37 partial).
type HeadRecord struct {
	Seq            int64  `json:"seq"`
	CheckpointID   string `json:"checkpoint_id"`
	CheckpointHash string `json:"checkpoint_hash"`
}

const headFileName = "HEAD.json"

func readHead(dir string) (HeadRecord, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, headFileName))
	if os.IsNotExist(err) {
		return HeadRecord{}, false, nil
	}
	if err != nil {
		return HeadRecord{}, false, err
	}
	var h HeadRecord
	if err := json.Unmarshal(b, &h); err != nil {
		return HeadRecord{}, false, fmt.Errorf("auditanchor: parse HEAD.json: %w", err)
	}
	return h, true, nil
}

// checkHead verifies the trusted HEAD pointer matches the chain latest.
func checkHead(dir string, latest Checkpoint) error {
	h, ok, err := readHead(dir)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("auditanchor: trusted HEAD record missing with checkpoints present (possible deletion of latest anchor)")
	}
	if h.Seq != latest.Seq || h.CheckpointID != latest.ID || h.CheckpointHash != latest.Hash() {
		return fmt.Errorf("auditanchor: HEAD record (seq=%d id=%s) does not match chain latest (seq=%d id=%s) — latest checkpoint deleted or replaced", h.Seq, h.CheckpointID, latest.Seq, latest.ID)
	}
	return nil
}

func writeHead(dir string, rec Record) error {
	h := HeadRecord{Seq: rec.Checkpoint.Seq, CheckpointID: rec.Checkpoint.ID, CheckpointHash: rec.Checkpoint.Hash()}
	b, _ := json.MarshalIndent(h, "", "  ")
	tmp := filepath.Join(dir, "HEAD.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, headFileName))
}

// Canonical returns the domain-separated canonical serialization that is
// hashed and signed. Struct field order is the canonical order.
func (c Checkpoint) Canonical() []byte {
	b, _ := json.Marshal(c)
	return append([]byte(domainPrefix), b...)
}

// Hash is the checkpoint identity used for prev-linkage.
func (c Checkpoint) Hash() string {
	sum := sha256.Sum256(c.Canonical())
	return hex.EncodeToString(sum[:])
}

// Sign produces a record for c under priv.
func Sign(c Checkpoint, priv ed25519.PrivateKey) Record {
	sig := ed25519.Sign(priv, c.Canonical())
	return Record{Checkpoint: c, Signature: sig}
}

// Verify checks a record's signature under the trusted key named by KeyID.
func Verify(rec Record, trusted map[string]ed25519.PublicKey) error {
	pub, ok := trusted[rec.Checkpoint.KeyID]
	if !ok {
		return fmt.Errorf("auditanchor: unknown signing key id %q", rec.Checkpoint.KeyID)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("auditanchor: trusted key %q has wrong size", rec.Checkpoint.KeyID)
	}
	if !ed25519.Verify(pub, rec.Checkpoint.Canonical(), rec.Signature) {
		return fmt.Errorf("auditanchor: signature verification failed (key %q)", rec.Checkpoint.KeyID)
	}
	if rec.Checkpoint.Version != Version {
		return fmt.Errorf("auditanchor: unsupported checkpoint version %d", rec.Checkpoint.Version)
	}
	return nil
}

// Snapshot reads (seq, head) from one consistent read-only transaction and
// cross-checks the head against the tail event in the same snapshot, so an
// inconsistent pair is never anchored.
func Snapshot(ctx context.Context, db *database.DB) (seq int64, head string, err error) {
	tx, err := db.Pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := tx.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain_head WHERE id = true`).Scan(&seq, &head); err != nil {
		return 0, "", fmt.Errorf("auditanchor: chain head unreadable: %w", err)
	}
	if seq == 0 {
		return seq, head, nil
	}
	var tailSeq int64
	var tailHash string
	if err := tx.QueryRow(ctx, `SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&tailSeq, &tailHash); err != nil {
		return 0, "", fmt.Errorf("auditanchor: chain tail unreadable: %w", err)
	}
	if tailSeq != seq || tailHash != head {
		return 0, "", fmt.Errorf("auditanchor: inconsistent snapshot (head seq=%d hash=%.8s…, tail seq=%d hash=%.8s…); refusing to anchor", seq, head, tailSeq, tailHash)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, "", err
	}
	return seq, head, nil
}

// Latest reads all checkpoint records from dir, sorted by seq.
func Latest(dir string) ([]Record, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || e.Name() == headFileName {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var rec Record
		if err := json.Unmarshal(b, &rec); err != nil {
			return nil, fmt.Errorf("auditanchor: parse %s: %w", e.Name(), err)
		}
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Checkpoint.Seq < recs[j].Checkpoint.Seq })
	return recs, nil
}

// OrderChain orders records by following prev-links from GENESIS. A fork
// (two checkpoints claiming the same predecessor) or a missing link is an
// error: the anchor log is append-only and single-writer by construction.
func OrderChain(recs []Record) ([]Record, error) {
	byPrev := map[string][]Record{}
	for _, r := range recs {
		byPrev[r.Checkpoint.PrevHash] = append(byPrev[r.Checkpoint.PrevHash], r)
	}
	var out []Record
	prev := GenesisPrev
	seen := map[string]bool{}
	for {
		next := byPrev[prev]
		if len(next) == 0 {
			break
		}
		if len(next) > 1 {
			return nil, fmt.Errorf("auditanchor: forked anchor chain at prev %s (%d candidates)", prev, len(next))
		}
		rec := next[0]
		if seen[rec.Checkpoint.ID] {
			return nil, fmt.Errorf("auditanchor: cycle in anchor chain at %s", rec.Checkpoint.ID)
		}
		seen[rec.Checkpoint.ID] = true
		out = append(out, rec)
		prev = rec.Checkpoint.Hash()
	}
	if len(out) != len(recs) {
		return nil, fmt.Errorf("auditanchor: %d checkpoint(s) unreachable from GENESIS (missing predecessor or replay)", len(recs)-len(out))
	}
	return out, nil
}

// VerifyChain verifies signatures, monotonic (non-decreasing) sequence,
// prev-linkage, and environment for a record set. Order is established by
// prev-links, not file names. It returns the latest checkpoint.
func VerifyChain(recs []Record, trusted map[string]ed25519.PublicKey, envID string) (Checkpoint, error) {
	if len(recs) == 0 {
		return Checkpoint{}, errors.New("auditanchor: no checkpoints found")
	}
	ordered, err := OrderChain(recs)
	if err != nil {
		return Checkpoint{}, err
	}
	var prevSeq int64 = -1
	for _, rec := range ordered {
		c := rec.Checkpoint
		if err := Verify(rec, trusted); err != nil {
			return Checkpoint{}, err
		}
		if c.EnvID != envID {
			return Checkpoint{}, fmt.Errorf("auditanchor: checkpoint %s has wrong environment %q (want %q)", c.ID, c.EnvID, envID)
		}
		if c.Seq < prevSeq {
			return Checkpoint{}, fmt.Errorf("auditanchor: non-monotonic sequence at checkpoint %s (seq %d after %d)", c.ID, c.Seq, prevSeq)
		}
		prevSeq = c.Seq
	}
	return ordered[len(ordered)-1].Checkpoint, nil
}

// VerifyAgainstDB verifies the full anchor chain and binds the latest
// checkpoint to the live DB head: DB behind the anchor means truncation;
// DB head mismatch at/after the anchored seq means rewrite.
func VerifyAgainstDB(ctx context.Context, db *database.DB, dir string, trusted map[string]ed25519.PublicKey, envID string) (Checkpoint, error) {
	recs, err := Latest(dir)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("auditanchor: read anchor dir: %w", err)
	}
	latest, err := VerifyChain(recs, trusted, envID)
	if err != nil {
		return Checkpoint{}, err
	}
	// Final acceptance §F: an older valid checkpoint must not pass as the
	// latest merely because newer checkpoint files were deleted. The
	// trusted HEAD pointer (written by Create) must match the chain latest.
	if err := checkHead(dir, latest); err != nil {
		return Checkpoint{}, err
	}
	seq, head, err := Snapshot(ctx, db)
	if err != nil {
		return Checkpoint{}, err
	}
	if seq < latest.Seq {
		return Checkpoint{}, fmt.Errorf("auditanchor: TRUNCATION detected: db head seq %d behind anchor seq %d", seq, latest.Seq)
	}
	if seq == latest.Seq && head != latest.HeadHash {
		return Checkpoint{}, fmt.Errorf("auditanchor: REWRITE detected: db head hash differs from anchored hash at seq %d", seq)
	}
	// Full local chain recomputation: catches content tampering that keeps
	// stored hashes/head unchanged (canonical hash no longer matches).
	if ok, badSeq, verr := rbac.VerifyChain(ctx, db.Pool); verr != nil {
		return Checkpoint{}, fmt.Errorf("auditanchor: chain recomputation error: %w", verr)
	} else if !ok {
		return Checkpoint{}, fmt.Errorf("auditanchor: chain recomputation mismatch at seq %d (content tampered or hashes stale)", badSeq)
	}
	// seq > anchor seq: verify the event AT the anchored seq matches.
	if seq > latest.Seq && latest.Seq > 0 {
		var atHash string
		err := db.Pool.QueryRow(ctx, `SELECT entry_hash FROM audit_events WHERE seq = $1`, latest.Seq).Scan(&atHash)
		if err != nil {
			return Checkpoint{}, fmt.Errorf("auditanchor: anchored event seq %d missing (truncation below head): %w", latest.Seq, err)
		}
		if atHash != latest.HeadHash {
			return Checkpoint{}, fmt.Errorf("auditanchor: REWRITE detected: event at anchored seq %d hash differs from anchor", latest.Seq)
		}
	}
	return latest, nil
}

// acquireCreateLock serializes checkpoint creation across operators/processes
// (single-writer invariant for the append-only anchor log).
func acquireCreateLock(dir string) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dir, ".create.lock")
	deadline := time.Now().Add(10 * time.Second)
	for {
		f, ferr := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
		if ferr == nil {
			return func() { _ = f.Close(); _ = os.Remove(lockPath) }, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("auditanchor: timed out acquiring create lock (another anchor creation in progress?)")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Create builds and signs a checkpoint from the current DB snapshot,
// linked to the latest existing checkpoint in dir (or GENESIS). Creation
// is serialized with a lock file so concurrent operators cannot fork the
// prev-link chain; the predecessor is resolved by chain order.
//
// Final acceptance §F: before extending the chain, Create VALIDATES the
// existing anchored prefix — signature verification for every predecessor
// (trusted map, falling back to the signing key's own derived public key
// for its key id), prev-link continuity, and DB binding (DB seq/head must
// not be behind or diverged from the latest anchor). A new signature must
// never legitimize a rewritten or truncated history: those are refused.
func Create(ctx context.Context, db *database.DB, dir, envID, keyID string, priv ed25519.PrivateKey, trusted map[string]ed25519.PublicKey) (Record, error) {
	unlock, err := acquireCreateLock(dir)
	if err != nil {
		return Record{}, err
	}
	defer unlock()
	seq, head, err := Snapshot(ctx, db)
	if err != nil {
		return Record{}, err
	}
	// Final acceptance §F: a new signature must not legitimize a locally
	// broken chain. Recompute the full hash chain before anchoring; a
	// mismatch anywhere (anchored prefix or tail) refuses creation —
	// anchoring resumes only after the discrepancy is resolved by an
	// operator (never by re-signing over it).
	if ok, badSeq, verr := rbac.VerifyChain(ctx, db.Pool); verr != nil {
		return Record{}, fmt.Errorf("refusing to anchor: chain recomputation error: %w", verr)
	} else if !ok {
		return Record{}, fmt.Errorf("refusing to anchor: chain recomputation mismatch at seq %d (rewrite or corruption suspected)", badSeq)
	}
	prevHash := GenesisPrev
	if recs, lerr := Latest(dir); lerr == nil && len(recs) > 0 {
		ordered, oerr := OrderChain(recs)
		if oerr != nil {
			return Record{}, oerr
		}
		verifyKeys := map[string]ed25519.PublicKey{}
		for k, v := range trusted {
			verifyKeys[k] = v
		}
		if _, ok := verifyKeys[keyID]; !ok {
			verifyKeys[keyID] = priv.Public().(ed25519.PublicKey)
		}
		latest, verr := VerifyChain(ordered, verifyKeys, envID)
		if verr != nil {
			return Record{}, fmt.Errorf("refusing to extend anchor chain: predecessor validation failed: %w", verr)
		}
		// If a HEAD pointer exists it must match the chain latest before
		// extending (a deleted newest checkpoint must not be silently
		// chained over). A missing HEAD is the legacy-bootstrap case:
		// Create (operator, signing key) re-establishes it below.
		if h, ok, herr := readHead(dir); herr != nil {
			return Record{}, herr
		} else if ok && (h.Seq != latest.Seq || h.CheckpointID != latest.ID || h.CheckpointHash != latest.Hash()) {
			return Record{}, fmt.Errorf("refusing to extend anchor chain: HEAD record (seq=%d id=%s) != chain latest (seq=%d id=%s) — latest checkpoint deleted or replaced", h.Seq, h.CheckpointID, latest.Seq, latest.ID)
		}
		if seq < latest.Seq {
			return Record{}, fmt.Errorf("refusing to anchor: DB seq %d behind latest anchor seq %d (truncation suspected)", seq, latest.Seq)
		}
		if seq == latest.Seq && head != latest.HeadHash {
			return Record{}, fmt.Errorf("refusing to anchor: DB head differs from anchored head at seq %d (rewrite suspected)", seq)
		}
		if seq > latest.Seq && latest.Seq > 0 {
			var atHash string
			if err := db.Pool.QueryRow(ctx, `SELECT entry_hash FROM audit_events WHERE seq = $1`, latest.Seq).Scan(&atHash); err != nil {
				return Record{}, fmt.Errorf("refusing to anchor: anchored event seq %d missing: %w", latest.Seq, err)
			}
			if atHash != latest.HeadHash {
				return Record{}, fmt.Errorf("refusing to anchor: anchored event at seq %d hash mismatch (rewrite suspected)", latest.Seq)
			}
		}
		prevHash = latest.Hash()
	} else if lerr != nil && !os.IsNotExist(lerr) {
		return Record{}, lerr
	}
	c := Checkpoint{
		Version:   Version,
		EnvID:     envID,
		ID:        uuid.NewString(),
		Seq:       seq,
		HeadHash:  head,
		Timestamp: time.Now().UTC().Truncate(time.Second),
		KeyID:     keyID,
		PrevHash:  prevHash,
	}
	rec := Sign(c, priv)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return Record{}, err
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	name := filepath.Join(dir, fmt.Sprintf("%020d-%s.json", seq, c.ID))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return Record{}, err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return Record{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return Record{}, err
	}
	if err := f.Close(); err != nil {
		return Record{}, err
	}
	// Advance the trusted HEAD pointer atomically (checkpoint file is
	// durable first; a crash between leaves HEAD at the predecessor and
	// verification fails closed on mismatch until an operator re-creates).
	if err := writeHead(dir, rec); err != nil {
		return Record{}, fmt.Errorf("checkpoint written but HEAD update failed: %w", err)
	}
	return rec, nil
}
