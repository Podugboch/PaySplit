package recovery

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
)

// ActivationRecord is the deployment-side trusted recovery activation state
// (final acceptance §A). It lives OUTSIDE the restored database, is written
// by the operator clearance CLI under a dedicated Ed25519 key, and is
// verified by the gate on every state read when configured. A restored
// database whose (self-attested) cleared state is older than this record —
// wrong epoch, wrong backup digest, wrong environment, missing or forged
// file — reads as QUARANTINED even if recovery_state says cleared. This is
// the independent freshness boundary a same-database rollback cannot forge.
//
// Honest limit: if BOTH the database and this file are rolled back together
// by an attacker controlling the deployment host, no detection is claimed.
type ActivationRecord struct {
	Epoch          int64  `json:"epoch"`
	BackupDigest   string `json:"backup_digest"`
	EvidenceDigest string `json:"evidence_digest"`
	EnvID          string `json:"env_id"`
	Signature      []byte `json:"signature"`
}

const activationDomain = "paysplit-recovery-activation/v1\n"

func (r ActivationRecord) canonical() []byte {
	cp := r
	cp.Signature = nil
	b, _ := json.Marshal(cp)
	return append([]byte(activationDomain), b...)
}

// SignActivation produces a signed record.
func SignActivation(r ActivationRecord, priv ed25519.PrivateKey) ActivationRecord {
	r.Signature = ed25519.Sign(priv, r.canonical())
	return r
}

// WriteActivationFile atomically writes the signed record (tmp+rename, 0640).
func WriteActivationFile(path string, r ActivationRecord) error {
	b, _ := json.MarshalIndent(r, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadActivationFile reads and signature-verifies an activation record.
func ReadActivationFile(path string, pub ed25519.PublicKey) (ActivationRecord, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured deployment path (config), not user input
	if err != nil {
		return ActivationRecord{}, err
	}
	var r ActivationRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return ActivationRecord{}, fmt.Errorf("parse activation file: %w", err)
	}
	if pub == nil || len(pub) != ed25519.PublicKeySize {
		return ActivationRecord{}, fmt.Errorf("activation public key missing/invalid")
	}
	if !ed25519.Verify(pub, r.canonical(), r.Signature) {
		return ActivationRecord{}, fmt.Errorf("activation signature verification failed")
	}
	return r, nil
}
