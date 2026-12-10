// Command recovery-verify produces the Phase 20 post-restore verification
// report (JSON) against a restored database. It is read-oriented (the
// integrity monitor runs in observe mode and records its run; nothing is
// repaired). Exit code is non-zero iff any FAIL check exists.
//
// With --evidence-out and --sign-key it also writes the exact report bytes
// plus an Ed25519 signature sidecar (<evidence-out>.sig): the clearance CLI
// verifies that signature before accepting the report as evidence, so an
// arbitrary digest or a hand-edited report cannot authorize clearance.
// The report binds epoch, backup digest, environment and timestamp; the
// provider-reconciliation check is always DEFERRED (external evidence is
// required and must be supplied to recovery-clear separately).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/auditanchor"
	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/integritymonitor"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/recovery"
	"github.com/Podugboch/PaySplit/migrations"
)

type check struct {
	Name   string `json:"name"`
	Class  string `json:"class"`  // local|independent|provider|maintainer
	Status string `json:"status"` // PASS|FAIL|DEFERRED|WARN
	Detail string `json:"detail,omitempty"`
}

type report struct {
	GeneratedAt  time.Time `json:"generated_at"`
	EnvID        string    `json:"env_id"`
	Epoch        int64     `json:"epoch"`
	BackupDigest string    `json:"backup_digest"`
	Quarantined  bool      `json:"quarantined"`
	Checks       []check   `json:"checks"`
}

func loadTrusted(dir string) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pem") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		block, _ := pem.Decode(b)
		if block == nil {
			continue
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			continue
		}
		if pub, ok := k.(ed25519.PublicKey); ok {
			out[strings.TrimSuffix(e.Name(), ".pem")] = pub
		}
	}
	return out
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator CLI flag path
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key in %s is not Ed25519", path)
	}
	return priv, nil
}

func main() {
	evidenceOut := flag.String("evidence-out", "", "write signed evidence report to this path")
	signKey := flag.String("sign-key", "", "Ed25519 private key PEM for signing the evidence report")
	flag.Parse()

	rep := report{GeneratedAt: time.Now().UTC()}
	var checks []check
	add := func(name, class, status, detail string) {
		checks = append(checks, check{Name: name, Class: class, Status: status, Detail: detail})
	}
	finish := func() {
		rep.Checks = checks
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		if *evidenceOut != "" {
			if *signKey == "" {
				fmt.Fprintln(os.Stderr, "--evidence-out requires --sign-key")
				os.Exit(2)
			}
			priv, err := loadPrivateKey(*signKey)
			if err != nil {
				fmt.Fprintln(os.Stderr, "load sign key:", err)
				os.Exit(2)
			}
			payload := append(out, '\n')
			sig := ed25519.Sign(priv, payload)
			if err := os.WriteFile(*evidenceOut, payload, 0o640); err != nil {
				fmt.Fprintln(os.Stderr, "write evidence:", err)
				os.Exit(2)
			}
			if err := os.WriteFile(*evidenceOut+".sig", sig, 0o640); err != nil {
				fmt.Fprintln(os.Stderr, "write evidence sig:", err)
				os.Exit(2)
			}
		}
		for _, c := range checks {
			if c.Status == "FAIL" {
				os.Exit(1)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cfg, err := config.Load()
	if cfg != nil {
		rep.EnvID = cfg.AuditAnchorEnvID
	}
	if err != nil {
		add("config_load", "local", "FAIL", "configuration invalid (values not printed)")
		finish()
		return
	}
	db, err := database.Open(ctx, cfg.DatabaseURL, 2, 1)
	if err != nil {
		add("db_connect", "local", "FAIL", err.Error())
		finish()
		return
	}
	defer db.Close()
	add("db_connect", "local", "PASS", "")

	ver, err := database.MigrationVersion(ctx, cfg.DatabaseURL, migrations.FS)
	if err != nil {
		add("migration_version", "local", "FAIL", err.Error())
	} else if ver < 31 {
		add("migration_version", "local", "FAIL", fmt.Sprintf("migration version %d < 31 (Phase 20 schema required)", ver))
	} else {
		add("migration_version", "local", "PASS", fmt.Sprintf("version %d", ver))
	}

	if cfg.DataEncryptionKeys == "" {
		add("data_encryption_keyring", "maintainer", "WARN", "DATA_ENCRYPTION_KEYS not set in this environment")
	} else if _, err := dataprotection.ParseKeys(cfg.DataEncryptionKeys, cfg.DataEncryptionCurrentKID); err != nil {
		add("data_encryption_keyring", "maintainer", "FAIL", "keyring does not parse: "+err.Error())
	} else {
		add("data_encryption_keyring", "maintainer", "PASS", "keyring parses (historical kids retained by operator custody)")
	}

	st, serr := recovery.NewGate(db).State(ctx)
	if serr != nil {
		add("recovery_state", "local", "FAIL", serr.Error())
	} else {
		rep.Epoch = st.Epoch
		rep.BackupDigest = st.BackupDigest
		rep.Quarantined = st.Quarantined
		add("recovery_state", "local", "PASS", fmt.Sprintf("epoch=%d quarantined=%v", st.Epoch, st.Quarantined))
	}

	var roleCount int
	_ = db.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname IN ('paysplit_migrator','paysplit_app','paysplit_worker','paysplit_readonly')`).Scan(&roleCount)
	if roleCount == 4 {
		add("restricted_roles_present", "maintainer", "PASS", "4/4 roles present")
	} else {
		add("restricted_roles_present", "maintainer", "FAIL", fmt.Sprintf("%d/4 roles present (run scripts/postgres_roles.sql)", roleCount))
	}

	mon := integritymonitor.NewService(db, nil, integritymonitor.ModeObserve, nil)
	res, err := mon.RunOnce(ctx)
	if err != nil {
		add("financial_integrity_monitor", "local", "FAIL", err.Error())
	} else if res.DriftCount > 0 || res.CriticalCount > 0 {
		add("financial_integrity_monitor", "local", "FAIL", fmt.Sprintf("drift=%d critical=%d (recorded as discrepancies; never auto-repaired)", res.DriftCount, res.CriticalCount))
	} else {
		add("financial_integrity_monitor", "local", "PASS", fmt.Sprintf("checks=%v", res.Checks))
	}

	if ok, badSeq, verr := rbac.VerifyChain(ctx, db.Pool); verr != nil {
		add("audit_chain", "local", "FAIL", verr.Error())
	} else if !ok {
		add("audit_chain", "local", "FAIL", fmt.Sprintf("chain mismatch at seq %d", badSeq))
	} else {
		add("audit_chain", "local", "PASS", "hash chain recomputes cleanly")
	}

	if cfg.AuditAnchorDir != "" {
		trusted := loadTrusted(filepath.Join(cfg.AuditAnchorDir, "trusted"))
		if len(trusted) == 0 {
			add("audit_anchor", "independent", "FAIL", "no trusted anchor public keys in <anchor-dir>/trusted")
		} else if _, err := auditanchor.VerifyAgainstDB(ctx, db, cfg.AuditAnchorDir, trusted, cfg.AuditAnchorEnvID); err != nil {
			add("audit_anchor", "independent", "FAIL", err.Error())
		} else {
			add("audit_anchor", "independent", "PASS", "anchor chain + DB head binding verified (anchored prefix only)")
		}
	} else {
		add("audit_anchor", "independent", "DEFERRED", "AUDIT_ANCHOR_DIR not configured in this environment")
	}

	// Deployment-side activation boundary status (signed record must match).
	// While still quarantined, absence of an activation record is the
	// expected pre-clearance state (DEFERRED, written by recovery-clear);
	// a CLEARED database without a valid matching record is a FAIL — that
	// is exactly the restored-cleared-state bypass this boundary exists for.
	if cfg.RecoveryActivationFile != "" && rep.Quarantined {
		add("recovery_activation", "independent", "DEFERRED", "quarantined: activation record is written at clearance time")
	} else if cfg.RecoveryActivationFile != "" {
		gate := recovery.NewGate(db)
		// Pubkey verified inside State via configured activation; here we
		// only need the gate's verdict, so load the pubkey the same way app does.
		if pub, perr := loadPub(cfg.RecoveryActivationPubKey); perr == nil {
			gate.WithActivation(cfg.RecoveryActivationFile, pub, cfg.AuditAnchorEnvID)
			if gst, gerr := gate.State(ctx); gerr != nil || gst.Quarantined {
				add("recovery_activation", "independent", "FAIL", "activation record missing/invalid/mismatched (DB state alone is insufficient)")
			} else {
				add("recovery_activation", "independent", "PASS", "signed activation record matches DB epoch/digest/env")
			}
		} else {
			add("recovery_activation", "independent", "FAIL", "activation pubkey unreadable")
		}
	} else {
		add("recovery_activation", "independent", "DEFERRED", "RECOVERY_ACTIVATION_FILE not configured in this environment")
	}

	add("provider_reconciliation", "provider", "DEFERRED", "requires same-provider transaction inventory before quarantine clearance")
	finish()
}

func loadPub(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator CLI flag path
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not Ed25519")
	}
	return pub, nil
}
