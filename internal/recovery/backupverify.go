package recovery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// BackupManifest mirrors scripts/backup-encrypted.sh output. The canonical
// signed bytes are: domain prefix + compact JSON (sorted keys) of every
// field except canonical_sha256 and signature, + trailing newline.
type BackupManifest struct {
	Version          int            `json:"version"`
	BackupID         string         `json:"backup_id"`
	CreatedAt        string         `json:"created_at"`
	EnvID            string         `json:"env_id"`
	DBVersion        string         `json:"db_version"`
	MigrationVersion int64          `json:"migration_version"`
	ArtifactSHA256   string         `json:"artifact_sha256"`
	ArtifactSize     int64          `json:"artifact_size"`
	Encryption       map[string]any `json:"encryption"`
	SigningKeyID     string         `json:"signing_key_id"`
	Sequence         int64          `json:"sequence"`
	AuditCheckpoint  map[string]any `json:"audit_checkpoint"`
	CanonicalSHA256  string         `json:"canonical_sha256"`
	Signature        []byte         `json:"signature"`
}

const backupManifestDomain = "paysplit-backup-manifest/v1\n"

// CanonicalBytes recomputes the signed canonical form from parsed fields.
func (m BackupManifest) CanonicalBytes() ([]byte, error) {
	body := map[string]any{
		"version":           m.Version,
		"backup_id":         m.BackupID,
		"created_at":        m.CreatedAt,
		"env_id":            m.EnvID,
		"db_version":        m.DBVersion,
		"migration_version": m.MigrationVersion,
		"artifact_sha256":   m.ArtifactSHA256,
		"artifact_size":     m.ArtifactSize,
		"encryption":        m.Encryption,
		"signing_key_id":    m.SigningKeyID,
		"sequence":          m.Sequence,
		"audit_checkpoint":  m.AuditCheckpoint,
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return append([]byte(backupManifestDomain), append(b, '\n')...), nil
}

// ParseBackupManifest parses manifest JSON rejecting duplicate top-level keys.
func ParseBackupManifest(raw []byte) (BackupManifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil {
		return BackupManifest{}, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return BackupManifest{}, fmt.Errorf("manifest is not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return BackupManifest{}, err
		}
		k, _ := kt.(string)
		if seen[k] {
			return BackupManifest{}, fmt.Errorf("duplicate manifest field %q", k)
		}
		seen[k] = true
		// Final acceptance §E: unknown top-level fields are rejected, not
		// silently ignored — the Go verifier canonicalizes a fixed field
		// set while the shell verifier hashes every field, so an extra
		// unsigned field must never pass one verifier and fail the other.
		switch k {
		case "version", "backup_id", "created_at", "env_id", "db_version",
			"migration_version", "artifact_sha256", "artifact_size",
			"encryption", "signing_key_id", "sequence", "audit_checkpoint",
			"canonical_sha256", "signature":
		default:
			return BackupManifest{}, fmt.Errorf("unknown manifest field %q", k)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return BackupManifest{}, err
		}
	}
	var m BackupManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return BackupManifest{}, err
	}
	// encryption/audit maps decode numbers as float64 — canonicalization in
	// CanonicalBytes goes through struct fields for scalars; nested maps are
	// re-marshaled from the generic maps. Integers survive (< 2^53).
	return m, nil
}

// VerifyBackupManifest verifies signature, canonical hash, and artifact
// digest+size for the pair (manifestPath, artifactPath). The manifest file
// name is artifactPath + ".manifest.json" by convention when manifestPath
// is empty.
func VerifyBackupManifest(manifestPath, artifactPath string, pub ed25519.PublicKey) (BackupManifest, error) {
	if manifestPath == "" {
		manifestPath = artifactPath + ".manifest.json"
	}
	raw, err := os.ReadFile(manifestPath) // #nosec G304 -- operator-configured backup dir listing (monitoring)
	if err != nil {
		return BackupManifest{}, err
	}
	m, err := ParseBackupManifest(raw)
	if err != nil {
		return BackupManifest{}, err
	}
	if m.Version != 1 {
		return BackupManifest{}, fmt.Errorf("unsupported manifest version %d", m.Version)
	}
	canon, err := m.CanonicalBytes()
	if err != nil {
		return BackupManifest{}, err
	}
	sum := sha256.Sum256(canon)
	if hex.EncodeToString(sum[:]) != m.CanonicalSHA256 {
		return BackupManifest{}, fmt.Errorf("canonical hash mismatch (manifest modified)")
	}
	if pub == nil || !ed25519.Verify(pub, canon, m.Signature) {
		return BackupManifest{}, fmt.Errorf("manifest signature verification failed")
	}
	info, err := os.Stat(artifactPath) // #nosec G304 -- operator-configured backup dir listing (monitoring)
	if err != nil {
		return BackupManifest{}, err
	}
	if info.Size() != m.ArtifactSize {
		return BackupManifest{}, fmt.Errorf("artifact size mismatch")
	}
	f, err := os.Open(artifactPath) // #nosec G304 -- operator-configured backup dir listing (monitoring)
	if err != nil {
		return BackupManifest{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return BackupManifest{}, err
	}
	if hex.EncodeToString(h.Sum(nil)) != m.ArtifactSHA256 {
		return BackupManifest{}, fmt.Errorf("artifact digest mismatch")
	}
	return m, nil
}

// ParseManifestTime parses the authenticated created_at of a manifest.
func ParseManifestTime(m BackupManifest) (time.Time, error) {
	return time.Parse(time.RFC3339, strings.TrimSpace(m.CreatedAt))
}
