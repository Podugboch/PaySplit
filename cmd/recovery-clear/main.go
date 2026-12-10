// Command recovery-clear is the Phase 20 operator tool that SETS recovery
// quarantine on a restored database and CLEARS it after verified recovery.
// It uses migrator-grade DATABASE_URL credentials (operator-held, never the
// API/worker runtime credentials) and is the ONLY supported clearance path:
// there is deliberately no HTTP endpoint and no runtime-role update path.
//
// Quarantine (restore tooling):
//
//	recovery-clear quarantine --db <url> --backup-digest <sha256>
//
// Clearance (all required — final acceptance §B authenticity):
//
//	recovery-clear clear --db <url> --epoch <n>
//	  --evidence-report <report.json> --evidence-sig <report.json.sig>
//	  --evidence-pubkey <report-signing-pub.pem>
//	  --provider-inventory-digest <sha256-of-external-inventory>
//	  --maker <uuid> --maker-key <maker-priv.pem> --maker-pub <maker-pub.pem>
//	  --checker <uuid> --checker-key <checker-priv.pem> --checker-pub <checker-pub.pem>
//	  --activation-file <path> --activation-key <activation-priv.pem> --env-id <id>
//
// Maker and checker must be cryptographically distinct operators: the CLI
// proves possession of BOTH private keys (signatures verified against the
// two distinct public keys) — two identity strings typed by one operator do
// not pass. The evidence report signature, epoch, backup digest, and env are
// all verified before the database function is called, and no FAIL check in
// the report is tolerated. The DB evidence digest stored is
// sha256(reportBytes || providerInventoryDigest). Maker/checker signatures
// over the clearance statement are persisted in the protected audit event.
// Clearance + audit commit in one transaction; the signed activation record
// is written afterwards (its absence keeps the gate closed even though the
// DB row cleared).
//
//	recovery-clear activate --db <url> --epoch <n> --evidence-digest <sha256>
//	  --maker <uuid> --maker-key ... --checker <uuid> --checker-key ...
//	  --pinned-maker-pub ... --pinned-checker-pub ...
//	  --activation-file <path> --activation-key <pem> --env-id <id>
//
// activate re-emits the signed activation record for an ALREADY-cleared
// epoch (e.g. the process was killed between the clearance transaction and
// the activation-file write). It requires the same pinned maker/checker
// authentication and that the DB clearance row exactly matches the epoch,
// evidence digest, and maker/checker identities. It cannot clear a
// quarantined database — that remains the `clear` path only.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/recovery"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func loadPriv(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 G703 -- operator CLI: path is an explicit operator flag naming the operator's own key file, never request/user input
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

func loadPub(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 G703 -- operator CLI: path is an explicit operator flag naming the operator's own key file, never request/user input
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key in %s is not Ed25519", path)
	}
	return pub, nil
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

// authenticateOperators loads both operator keys, proves possession of both
// private keys, and requires the presented public keys to byte-match the
// deployment-pinned enrolled keys (final acceptance §B). Two identity
// strings typed by one operator, self-generated keypairs, or a single
// shared keypair all fail here.
func authenticateOperators(makerKey, makerPubPath, checkerKey, checkerPubPath, pinnedMakerPub, pinnedCheckerPub string) (mPriv, cPriv ed25519.PrivateKey, mPub, cPub ed25519.PublicKey) {
	mPriv, err := loadPriv(makerKey)
	if err != nil {
		log.Fatalf("maker key: %v", err)
	}
	cPriv, err = loadPriv(checkerKey)
	if err != nil {
		log.Fatalf("checker key: %v", err)
	}
	mPub, err = loadPub(makerPubPath)
	if err != nil {
		log.Fatalf("maker pub: %v", err)
	}
	cPub, err = loadPub(checkerPubPath)
	if err != nil {
		log.Fatalf("checker pub: %v", err)
	}
	if string(mPub) == string(cPub) {
		log.Fatal("maker and checker public keys are identical (not independent operators)")
	}
	if string(pubOf(mPriv)) != string(mPub) || string(pubOf(cPriv)) != string(cPub) {
		log.Fatal("maker/checker key pair mismatch (possession not proven)")
	}
	if pinnedMakerPub == "" || pinnedCheckerPub == "" {
		log.Fatal("--pinned-maker-pub and --pinned-checker-pub are required")
	}
	pinMaker, err := loadPub(pinnedMakerPub)
	if err != nil {
		log.Fatalf("pinned maker pub: %v", err)
	}
	pinChecker, err := loadPub(pinnedCheckerPub)
	if err != nil {
		log.Fatalf("pinned checker pub: %v", err)
	}
	if string(pinMaker) == string(pinChecker) {
		log.Fatal("pinned maker and checker keys are identical (enrollment is not independent)")
	}
	if string(pinMaker) != string(mPub) || string(pinChecker) != string(cPub) {
		log.Fatal("presented maker/checker public key does not match the deployment-pinned enrolled key")
	}
	return mPriv, cPriv, mPub, cPub
}

type evidenceReport struct {
	GeneratedAt  time.Time `json:"generated_at"`
	Epoch        int64     `json:"epoch"`
	BackupDigest string    `json:"backup_digest"`
	EnvID        string    `json:"env_id"`
	Checks       []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	} `json:"checks"`
}

// maxEvidenceAge bounds report freshness at clearance time (final
// acceptance §B): a signed but stale report (evidence gathered before a
// later discrepancy, or replayed from an earlier recovery) cannot clear.
const maxEvidenceAge = 24 * time.Hour

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: recovery-clear <quarantine|clear> [flags]")
	}
	mode := os.Args[1]
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	dbURL := fs.String("db", os.Getenv("DATABASE_URL"), "database URL (migrator credentials)")
	backupDigest := fs.String("backup-digest", "", "sha256 of the restored backup artifact (quarantine)")
	epoch := fs.Int64("epoch", -1, "recovery epoch to clear (clear)")
	maker := fs.String("maker", "", "maker user UUID (clear)")
	checker := fs.String("checker", "", "checker user UUID, distinct from maker (clear)")
	makerKey := fs.String("maker-key", "", "maker Ed25519 private key PEM (clear)")
	makerPub := fs.String("maker-pub", "", "maker Ed25519 public key PEM (clear)")
	checkerKey := fs.String("checker-key", "", "checker Ed25519 private key PEM (clear)")
	checkerPub := fs.String("checker-pub", "", "checker Ed25519 public key PEM (clear)")
	evReport := fs.String("evidence-report", "", "signed recovery-verify report JSON (clear)")
	evSig := fs.String("evidence-sig", "", "detached Ed25519 signature over the report bytes (clear)")
	evPub := fs.String("evidence-pubkey", "", "report-signing public key PEM (clear)")
	invDigest := fs.String("provider-inventory-digest", "", "sha256 of external provider inventory evidence (clear)")
	actFile := fs.String("activation-file", "", "deployment activation record path to write (clear)")
	actKey := fs.String("activation-key", "", "activation signing private key PEM (clear)")
	envID := fs.String("env-id", "", "environment identity bound into activation record (clear)")
	// Final acceptance §B: enrolled-operator pinning. The public keys the
	// operator presents must byte-match these deployment-pinned files;
	// possession of any self-generated keypair is not authorization.
	pinnedMakerPub := fs.String("pinned-maker-pub", "", "deployment-pinned maker public key PEM (clear, required)")
	pinnedCheckerPub := fs.String("pinned-checker-pub", "", "deployment-pinned checker public key PEM (clear, required)")
	pinnedEvidencePub := fs.String("pinned-evidence-pub", "", "deployment-pinned evidence-report signing public key PEM (clear, required)")
	allowUnanchored := fs.Bool("allow-unanchored-clearance", false, "explicitly acknowledge clearance while the report's audit_anchor check is DEFERRED (recorded in audit; never for production)")
	evDigest := fs.String("evidence-digest", "", "evidence digest recorded in the DB clearance row (activate only)")
	_ = fs.Parse(os.Args[2:])
	if *dbURL == "" {
		log.Fatal("--db (or DATABASE_URL) is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := database.Open(ctx, *dbURL, 2, 1)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	switch mode {
	case "quarantine":
		if *backupDigest == "" {
			log.Fatal("--backup-digest is required")
		}
		newEpoch, err := recovery.SetQuarantine(ctx, db, *backupDigest)
		if err != nil {
			log.Fatalf("set quarantine: %v", err)
		}
		log.Printf("quarantined: epoch=%d", newEpoch)
	case "clear":
		makerID, err1 := uuid.Parse(*maker)
		checkerID, err2 := uuid.Parse(*checker)
		if err1 != nil || err2 != nil || makerID == checkerID {
			log.Fatal("--maker and --checker must be distinct UUIDs")
		}
		if *epoch < 0 {
			log.Fatal("--epoch is required")
		}
		// --- Authenticate maker & checker as distinct key holders. ---
		if *pinnedEvidencePub == "" {
			log.Fatal("--pinned-evidence-pub is required for clearance")
		}
		mPriv, cPriv, mPub, cPub := authenticateOperators(*makerKey, *makerPub, *checkerKey, *checkerPub, *pinnedMakerPub, *pinnedCheckerPub)
		// --- Authenticate the evidence report. ---
		reportBytes, err := os.ReadFile(*evReport) // #nosec G304 G703 -- operator CLI flag paths (operator-supplied, never request input)
		if err != nil {
			log.Fatalf("evidence report: %v", err)
		}
		sigBytes, err := os.ReadFile(*evSig) // #nosec G304 G703 -- operator CLI flag paths (operator-supplied, never request input)
		if err != nil {
			log.Fatalf("evidence signature: %v", err)
		}
		evPubK, err := loadPub(*evPub)
		if err != nil {
			log.Fatalf("evidence pubkey: %v", err)
		}
		pinEv, err := loadPub(*pinnedEvidencePub)
		if err != nil {
			log.Fatalf("pinned evidence pub: %v", err)
		}
		if string(pinEv) != string(evPubK) {
			log.Fatal("evidence public key does not match the deployment-pinned report-signing key")
		}
		if !ed25519.Verify(evPubK, reportBytes, sigBytes) {
			log.Fatal("evidence report signature INVALID (evidence not authentic)")
		}
		var rep evidenceReport
		if err := json.Unmarshal(reportBytes, &rep); err != nil {
			log.Fatalf("parse evidence report: %v", err)
		}
		// Freshness: signed but stale evidence is refused (replay /
		// discrepancy-after-approval window).
		age := time.Since(rep.GeneratedAt)
		if rep.GeneratedAt.IsZero() || age > maxEvidenceAge || age < -5*time.Minute {
			log.Fatalf("evidence report is missing, stale (age %s > %s) or future-dated — clearance refused", age, maxEvidenceAge)
		}
		unanchored := false
		for _, c := range rep.Checks {
			switch c.Status {
			case "PASS":
			case "FAIL":
				log.Fatalf("evidence report contains FAIL check %s — clearance refused", c.Name)
			case "WARN":
				log.Fatalf("evidence report contains WARN check %s — clearance refused (resolve the warning first)", c.Name)
			case "DEFERRED":
				// Only external-evidence checks may defer: provider
				// reconciliation (covered by the separately required
				// inventory digest) and the activation record itself
				// (written by this CLI at clearance). Audit-anchor
				// deferral requires the explicit acknowledgement flag.
				switch c.Name {
				case "provider_reconciliation", "recovery_activation":
				case "audit_anchor":
					if !*allowUnanchored {
						log.Fatal("evidence report audit_anchor check is DEFERRED — configure anchor verification or pass --allow-unanchored-clearance as an explicit recorded acknowledgement")
					}
					unanchored = true
				default:
					log.Fatalf("evidence report contains DEFERRED check %s — clearance refused", c.Name)
				}
			default:
				log.Fatalf("evidence report contains unknown check status %q for %s — clearance refused", c.Status, c.Name)
			}
		}
		if len(*invDigest) != 64 {
			log.Fatal("--provider-inventory-digest (64-hex sha256 of external provider inventory) is required")
		}
		if _, err := hex.DecodeString(*invDigest); err != nil {
			log.Fatal("--provider-inventory-digest is not hex")
		}
		st, err := recovery.NewGate(db).State(ctx)
		if err != nil || !st.Quarantined || st.Epoch != *epoch {
			log.Fatalf("clearance refused: epoch=%d quarantined=%v err=%v", st.Epoch, st.Quarantined, err)
		}
		if rep.Epoch != st.Epoch || rep.BackupDigest != st.BackupDigest {
			log.Fatal("evidence report epoch/backup mismatch with current recovery state")
		}
		if *envID == "" {
			log.Fatal("--env-id is required for clearance (environment binding is mandatory)")
		}
		if rep.EnvID != *envID {
			log.Fatal("evidence report environment mismatch")
		}
		if *actFile == "" || *actKey == "" {
			log.Fatal("--activation-file and --activation-key are required for clearance (the signed deployment-side activation record is part of clearance, not an optional follow-up)")
		}
		// Evidence digest binding report + external inventory.
		h := sha256.New()
		h.Write(reportBytes)
		h.Write([]byte(*invDigest))
		evidenceDigest := hex.EncodeToString(h.Sum(nil))
		// Maker+checker signatures over the clearance statement. They are
		// persisted in the protected audit event so the authorization is
		// independently re-verifiable later against the pinned public keys
		// (final acceptance §B — possession proven at clearance time must
		// leave durable evidence, not just a discarded self-check).
		stmt := fmt.Sprintf("paysplit-recovery-clear/v1 epoch=%d backup=%s evidence=%s maker=%s checker=%s", *epoch, st.BackupDigest, evidenceDigest, makerID, checkerID)
		makerSig := ed25519.Sign(mPriv, []byte(stmt))
		checkerSig := ed25519.Sign(cPriv, []byte(stmt))
		if !ed25519.Verify(mPub, []byte(stmt), makerSig) || !ed25519.Verify(cPub, []byte(stmt), checkerSig) {
			log.Fatal("operator signature verification failed")
		}
		err = db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT recovery_clear($1, $2, $3, $4)`, *epoch, evidenceDigest, makerID, checkerID); err != nil {
				return err
			}
			return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
				ActorID: &makerID, ActorType: "system",
				Action: "recovery.quarantine_cleared", TargetType: "recovery_state", TargetID: "epoch",
				Outcome: rbac.AuditSuccess, ReasonCode: "recovery_clearance",
				Metadata: map[string]any{
					"epoch": *epoch, "checker_id": checkerID.String(), "evidence_digest": evidenceDigest,
					"unanchored_clearance": unanchored,
					"maker_signature":      hex.EncodeToString(makerSig),
					"checker_signature":    hex.EncodeToString(checkerSig),
				},
			})
		})
		if err != nil {
			log.Fatalf("clear quarantine: %v", err)
		}
		// Write the deployment-side activation record. Until this signed
		// file exists and matches, the gate stays closed even though the
		// DB row cleared — the independent boundary (§A). Required above:
		// clearance without it is refused before any DB change.
		actPriv, err := loadPriv(*actKey)
		if err != nil {
			log.Fatalf("activation key: %v", err)
		}
		rec := recovery.SignActivation(recovery.ActivationRecord{
			Epoch: *epoch, BackupDigest: st.BackupDigest, EvidenceDigest: evidenceDigest, EnvID: *envID,
		}, actPriv)
		if err := recovery.WriteActivationFile(*actFile, rec); err != nil {
			log.Fatalf("write activation file: %v", err)
		}
		log.Printf("activation record written epoch=%d", *epoch)
		log.Printf("cleared: epoch=%d", *epoch)
	case "activate":
		// Re-emit the signed activation record for an already-cleared epoch
		// (interrupted clearance: DB tx committed, process died before the
		// activation file was written). Same pinned maker/checker
		// authentication as `clear`, and the DB clearance row must match
		// epoch + evidence digest + maker/checker exactly. This mode can
		// never clear a quarantined database.
		makerID, err1 := uuid.Parse(*maker)
		checkerID, err2 := uuid.Parse(*checker)
		if err1 != nil || err2 != nil || makerID == checkerID {
			log.Fatal("--maker and --checker must be distinct UUIDs")
		}
		if *epoch < 0 {
			log.Fatal("--epoch is required")
		}
		if *envID == "" {
			log.Fatal("--env-id is required for activation (environment binding is mandatory)")
		}
		if *actFile == "" || *actKey == "" {
			log.Fatal("--activation-file and --activation-key are required for activation")
		}
		if len(*evDigest) != 64 {
			log.Fatal("--evidence-digest (64-hex sha256 from the DB clearance row) is required for activate")
		}
		if _, err := hex.DecodeString(*evDigest); err != nil {
			log.Fatal("--evidence-digest is not hex")
		}
		mPriv, cPriv, mPub, cPub := authenticateOperators(*makerKey, *makerPub, *checkerKey, *checkerPub, *pinnedMakerPub, *pinnedCheckerPub)
		var dbEpoch int64
		var quarantined bool
		var backupDigest string
		if err := db.Pool.QueryRow(ctx, `SELECT epoch, quarantined, backup_digest FROM recovery_state WHERE id=true`).Scan(&dbEpoch, &quarantined, &backupDigest); err != nil {
			log.Fatalf("read recovery state: %v", err)
		}
		if quarantined {
			log.Fatal("database is still quarantined — use `clear`, not `activate`")
		}
		if dbEpoch != *epoch {
			log.Fatalf("epoch mismatch: db=%d flag=%d", dbEpoch, *epoch)
		}
		var evRow, mkRow, ckRow string
		if err := db.Pool.QueryRow(ctx, `SELECT evidence_digest, maker_id::text, checker_id::text FROM recovery_clearances WHERE epoch=$1 ORDER BY created_at DESC LIMIT 1`, *epoch).Scan(&evRow, &mkRow, &ckRow); err != nil {
			log.Fatalf("no clearance row for epoch %d: %v", *epoch, err)
		}
		if evRow != *evDigest || mkRow != makerID.String() || ckRow != checkerID.String() {
			log.Fatal("clearance row does not match supplied evidence digest / maker / checker — activation refused")
		}
		stmt := fmt.Sprintf("paysplit-recovery-clear/v1 epoch=%d backup=%s evidence=%s maker=%s checker=%s", *epoch, backupDigest, *evDigest, makerID, checkerID)
		makerSig := ed25519.Sign(mPriv, []byte(stmt))
		checkerSig := ed25519.Sign(cPriv, []byte(stmt))
		if !ed25519.Verify(mPub, []byte(stmt), makerSig) || !ed25519.Verify(cPub, []byte(stmt), checkerSig) {
			log.Fatal("operator signature verification failed")
		}
		// Protected audit for the re-emission (idempotent: safe to retry).
		err = db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
				ActorID: &makerID, ActorType: "system",
				Action: "recovery.activation_reemitted", TargetType: "recovery_state", TargetID: "epoch",
				Outcome: rbac.AuditSuccess, ReasonCode: "recovery_activation_reemit",
				Metadata: map[string]any{
					"epoch": *epoch, "checker_id": checkerID.String(), "evidence_digest": *evDigest,
					"maker_signature": hex.EncodeToString(makerSig), "checker_signature": hex.EncodeToString(checkerSig),
				},
			})
		})
		if err != nil {
			log.Fatalf("audit activation re-emission: %v", err)
		}
		actPriv, err := loadPriv(*actKey)
		if err != nil {
			log.Fatalf("activation key: %v", err)
		}
		rec := recovery.SignActivation(recovery.ActivationRecord{
			Epoch: *epoch, BackupDigest: backupDigest, EvidenceDigest: *evDigest, EnvID: *envID,
		}, actPriv)
		if err := recovery.WriteActivationFile(*actFile, rec); err != nil {
			log.Fatalf("write activation file: %v", err)
		}
		log.Printf("activation record re-emitted epoch=%d", *epoch)
	default:
		log.Fatalf("unknown mode %q (want quarantine|clear|activate)", mode)
	}
}
