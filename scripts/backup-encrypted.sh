#!/usr/bin/env bash
# Authenticated encrypted logical PostgreSQL backup (Security 2.0 Phase 20).
#
# Usage: scripts/backup-encrypted.sh [output-dir]
# Required env:
#   DATABASE_URL            source database (never printed)
#   BACKUP_PASSPHRASE_FILE  gpg symmetric passphrase file (0600, OUTSIDE repo
#                           and outside the backup storage trust domain)
#   BACKUP_SIGNING_KEY      Ed25519 private key PEM (operator custody, NEVER
#                           in the backup dir or artifact)
#   BACKUP_KEY_ID           signing key identifier recorded in the manifest
#   BACKUP_ENV_ID           source environment identity (explicit, required)
# Output: <out>/paysplit-<stamp>.sql.gpg (+ .sha256 sidecar, retained for
# compatibility only — it is NOT the authenticity mechanism),
#         <out>/paysplit-<stamp>.manifest.json (signed manifest),
#         index append in <out>/backup-index.log + <out>/backup-seq counter
#         (the local freshness/trusted-state fixture; custody of this index
#         must be at least as strong as the signing key — see Phase 20 report).
# The dump streams pg_dump -> gpg; no plaintext artifact touches disk.
# Logical backups only: this is NOT point-in-time recovery.
set -euo pipefail

OUT_DIR="${1:-./backups}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR" 2>/dev/null || true

if [ -z "${DATABASE_URL:-}" ] && [ -f .env ]; then
  DATABASE_URL=$(grep -E '^DATABASE_URL=' .env | tail -1 | cut -d= -f2- | tr -d '"')
fi
[ -n "${DATABASE_URL:-}" ] || { echo "DATABASE_URL is not set" >&2; exit 1; }
[ -n "${BACKUP_PASSPHRASE_FILE:-}" ] && [ -f "$BACKUP_PASSPHRASE_FILE" ] || { echo "BACKUP_PASSPHRASE_FILE missing" >&2; exit 1; }
[ -n "${BACKUP_SIGNING_KEY:-}" ] && [ -f "$BACKUP_SIGNING_KEY" ] || { echo "BACKUP_SIGNING_KEY missing" >&2; exit 1; }
[ -n "${BACKUP_KEY_ID:-}" ] || { echo "BACKUP_KEY_ID is not set" >&2; exit 1; }
[ -n "${BACKUP_ENV_ID:-}" ] || { echo "BACKUP_ENV_ID is not set (explicit source identity required)" >&2; exit 1; }
for t in pg_dump psql gpg openssl python3; do command -v "$t" >/dev/null || { echo "$t not found" >&2; exit 1; }; done

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
FILE="$OUT_DIR/paysplit-$STAMP.sql.gpg"
TMP="$FILE.tmp.$$"
trap 'rm -f "$TMP" "$TMP.canon" "$TMP.manifest"' EXIT

pg_dump --no-owner --no-privileges "$DATABASE_URL" | \
  gpg --batch --yes --pinentry-mode loopback \
      --passphrase-file "$BACKUP_PASSPHRASE_FILE" \
      --cipher-algo AES256 --compress-algo none \
      --output "$TMP" --symmetric
mv "$TMP" "$FILE"
# Final acceptance §E/K: until the signed manifest exists, ANY failure
# (seq allocation, signing, canonicalization) removes the unverifiable
# artifact — a partial/interrupted backup can never linger as a
# seemingly-valid .gpg that monitoring might pick by mtime. The trap is
# cleared only after the manifest is in place (end of script).
trap 'rm -f "$FILE"' EXIT
chmod 600 "$FILE"
sha256sum "$FILE" > "$FILE.sha256"

# Freshness sequence (trusted local index; see header caveat). Serialized
# with flock when available so concurrent producers cannot mint duplicate
# sequence numbers (final acceptance §E).
SEQ_FILE="$OUT_DIR/backup-seq"
exec 9>"$OUT_DIR/.backup-seq.lock"
if command -v flock >/dev/null 2>&1; then flock 9; fi
SEQ=$(cat "$SEQ_FILE" 2>/dev/null || echo 0)
case "$SEQ" in ''|*[!0-9]*) echo "corrupt backup-seq counter" >&2; exit 1;; esac
SEQ=$((SEQ + 1))
printf '%s' "$SEQ" > "$SEQ_FILE.tmp.$$" && mv "$SEQ_FILE.tmp.$$" "$SEQ_FILE"
# Lock released at script exit (fd 9 closes); the index append below happens
# under the same lock acquisition window end. NOTE: flock held for the whole
# script run once taken — concurrent backups serialize (intended).

DB_VERSION=$(psql "$DATABASE_URL" -tA -c "SHOW server_version" | tr -d '[:space:]')
MIGRATION_VERSION=$(psql "$DATABASE_URL" -tA -c "SELECT max(version_id) FROM goose_db_version" | tr -d '[:space:]')
AUDIT_SEQ=$(psql "$DATABASE_URL" -tA -c "SELECT COALESCE((SELECT last_seq FROM audit_chain_head WHERE id=true),0)" 2>/dev/null | tr -d '[:space:]' || echo "")
ARTIFACT_SHA=$(sha256sum "$FILE" | cut -d' ' -f1)
ARTIFACT_SIZE=$(stat -c%s "$FILE")
BACKUP_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
CREATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Canonical manifest (sorted keys, compact separators, domain prefix line):
# the exact bytes that are Ed25519-signed.
CANON="$FILE.canon.tmp.$$"
MANIFEST_TMP="$FILE.manifest.tmp.$$"
trap 'rm -f "$FILE" "$CANON" "$MANIFEST_TMP"' EXIT
BACKUP_ID="$BACKUP_ID" CREATED_AT="$CREATED_AT" DB_VERSION="$DB_VERSION" \
MIGRATION_VERSION="$MIGRATION_VERSION" AUDIT_SEQ="$AUDIT_SEQ" \
ARTIFACT_SHA="$ARTIFACT_SHA" ARTIFACT_SIZE="$ARTIFACT_SIZE" SEQ="$SEQ" \
python3 - "$CANON" <<'PY'
import json, os, sys
m = {
  "version": 1,
  "backup_id": os.environ["BACKUP_ID"],
  "created_at": os.environ["CREATED_AT"],
  "env_id": os.environ["BACKUP_ENV_ID"],
  "db_version": os.environ["DB_VERSION"],
  "migration_version": int(os.environ["MIGRATION_VERSION"] or 0),
  "artifact_sha256": os.environ["ARTIFACT_SHA"],
  "artifact_size": int(os.environ["ARTIFACT_SIZE"]),
  "encryption": {"tool": "gpg", "cipher": "AES256", "mode": "symmetric-passphrase-file"},
  "signing_key_id": os.environ["BACKUP_KEY_ID"],
  "sequence": int(os.environ["SEQ"]),
  "audit_checkpoint": ({"seq": int(os.environ["AUDIT_SEQ"])} if os.environ.get("AUDIT_SEQ") else None),
}
canon = "paysplit-backup-manifest/v1\n" + json.dumps(m, sort_keys=True, separators=(",", ":")) + "\n"
open(sys.argv[1], "w").write(canon)
PY
openssl pkeyutl -sign -inkey "$BACKUP_SIGNING_KEY" -rawin -in "$CANON" -out "$FILE.sig.$$"
python3 - "$CANON" "$FILE.sig.$$" "$MANIFEST_TMP" <<'PY'
import base64, hashlib, json, sys
canon = open(sys.argv[1], "rb").read()
sig = open(sys.argv[2], "rb").read()
body = canon.split(b"\n", 1)[1]
manifest = json.loads(body)
manifest["canonical_sha256"] = hashlib.sha256(canon).hexdigest()
manifest["signature"] = base64.b64encode(sig).decode()
open(sys.argv[3], "w").write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
PY
rm -f "$CANON" "$FILE.sig.$$"
MANIFEST="$FILE.manifest.json"
mv "$MANIFEST_TMP" "$MANIFEST"
chmod 600 "$MANIFEST"
trap - EXIT
printf '%s %s %s %s\n' "$SEQ" "$BACKUP_ID" "$ARTIFACT_SHA" "$CREATED_AT" >> "$OUT_DIR/backup-index.log"
sha256sum -c "$FILE.sha256" >/dev/null
echo "authenticated encrypted backup written: $FILE (seq=$SEQ)"
