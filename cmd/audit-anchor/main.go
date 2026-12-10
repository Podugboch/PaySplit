// Command audit-anchor creates and verifies independently-signed audit
// chain checkpoints (Phase 20). It is an OPERATOR tool: it uses migrator-
// grade DATABASE_URL access and an Ed25519 signing key that must live
// OUTSIDE the API/worker runtime credential boundary (the app and worker
// never hold this key). Usage:
//
//	audit-anchor create --db <url> --dir <anchor-dir> --key <private.pem> --key-id <id> --env-id <id> --pubkeys <trusted-dir>
//	audit-anchor verify --db <url> --dir <anchor-dir> --pubkeys <trusted-dir> --env-id <id>
//
// Creation REQUIRES --pubkeys (final acceptance §F): the trusted public-key
// set — which must contain --key-id — is what validates the predecessor
// chain before extending it. Creating without pinned trusted keys would
// let the signer's own key bootstrap trust in whatever files are present.
//
// Trusted public keys are PEM (SubjectPublicKeyInfo) files named
// <key-id>.pem inside the --pubkeys directory.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/auditanchor"
	"github.com/Podugboch/PaySplit/internal/database"
)

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G703 -- operator CLI: path is an explicit operator flag naming the operator's own key file, never request/user input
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

func loadTrusted(dir string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pem") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G703 -- operator CLI trusted-key directory listing (operator-supplied dir, basenames from ReadDir)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(b)
		if block == nil {
			continue
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%s: not an Ed25519 public key", e.Name())
		}
		out[strings.TrimSuffix(e.Name(), ".pem")] = pub
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no trusted public keys in %s", dir)
	}
	return out, nil
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: audit-anchor <create|verify> [flags]")
	}
	mode := os.Args[1]
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	dbURL := fs.String("db", os.Getenv("DATABASE_URL"), "database URL (migrator/operator credentials)")
	dir := fs.String("dir", "", "anchor checkpoint directory (append-only store)")
	envID := fs.String("env-id", "", "environment identity bound into checkpoints")
	keyPath := fs.String("key", "", "Ed25519 private key PEM (create only; operator custody)")
	keyID := fs.String("key-id", "", "signing key identifier (create only)")
	pubDir := fs.String("pubkeys", "", "trusted public keys directory (verify only)")
	_ = fs.Parse(os.Args[2:])
	if *dbURL == "" || *dir == "" || *envID == "" {
		log.Fatal("--db, --dir, --env-id are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := database.Open(ctx, *dbURL, 2, 1)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	switch mode {
	case "create":
		if *keyPath == "" || *keyID == "" {
			log.Fatal("--key and --key-id are required for create")
		}
		priv, err := loadPrivateKey(*keyPath)
		if err != nil {
			log.Fatalf("load signing key: %v", err)
		}
		if *pubDir == "" {
			log.Fatal("--pubkeys (trusted public-key directory) is required for create (final acceptance §F: predecessor validation must be pinned, never bootstrapped from the signing key)")
		}
		trusted, err := loadTrusted(*pubDir)
		if err != nil {
			log.Fatalf("load trusted keys: %v", err)
		}
		if _, ok := trusted[*keyID]; !ok {
			log.Fatalf("trusted key set does not contain --key-id %q (the creating key must be pinned)", *keyID)
		}
		rec, err := auditanchor.Create(ctx, db, *dir, *envID, *keyID, priv, trusted)
		if err != nil {
			log.Fatalf("create checkpoint: %v", err)
		}
		fmt.Printf("checkpoint created id=%s seq=%d key=%s\n", rec.Checkpoint.ID, rec.Checkpoint.Seq, rec.Checkpoint.KeyID)
	case "verify":
		if *pubDir == "" {
			log.Fatal("--pubkeys is required for verify")
		}
		trusted, err := loadTrusted(*pubDir)
		if err != nil {
			log.Fatalf("load trusted keys: %v", err)
		}
		latest, err := auditanchor.VerifyAgainstDB(ctx, db, *dir, trusted, *envID)
		if err != nil {
			log.Fatalf("VERIFY FAILED: %v", err)
		}
		fmt.Printf("verify OK latest seq=%d id=%s\n", latest.Seq, latest.ID)
	default:
		log.Fatalf("unknown mode %q (want create|verify)", mode)
	}
}
