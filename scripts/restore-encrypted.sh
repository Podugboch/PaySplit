#!/usr/bin/env bash
# Authenticated restore into an ISOLATED database + mandatory quarantine
# (Security 2.0 Phase 20).
#
# Usage: restore-encrypted.sh <backup.sql.gpg> <isolated-target-url>
# Required env:
#   BACKUP_PASSPHRASE_FILE   same passphrase as backup
#   BACKUP_PUBKEY            trusted manifest signing public key PEM
#   RESTORE_ADMIN_URL        migrator URL for the TARGET database (used only
#                            to call recovery_set_quarantine; never the app URL)
# Optional: BACKUP_INDEX (freshness), BACKUP_ALLOW_ROLLBACK=1 (explicit
# operator rollback decision), EXPECTED_BACKUP_ENV_ID.
# Steps: refuse primary target -> verify signed manifest + artifact ->
# decrypt stream into psql -> set recovery quarantine (epoch bump +
# restored-authority invalidation) BEFORE anything serves traffic.
# The restored database starts QUARANTINED: financial execution stays
# suspended until recovery verification + maker-checker clearance via
# cmd/recovery-clear.
set -euo pipefail

FILE="${1:-}"; TARGET="${2:-}"
if [ -z "$FILE" ] || [ -z "$TARGET" ]; then
  echo "usage: $0 <backup.sql.gpg> <isolated-target-database-url>" >&2; exit 1
fi
if [ -f .env ]; then
  PRIMARY=$(grep -E '^DATABASE_URL=' .env | tail -1 | cut -d= -f2- | tr -d '"')
  if [ "$TARGET" = "$PRIMARY" ]; then
    echo "refusing to restore over the primary DATABASE_URL from .env" >&2; exit 1
  fi
fi
[ -f "$FILE" ] || { echo "backup file not found: $FILE" >&2; exit 1; }
[ -n "${BACKUP_PASSPHRASE_FILE:-}" ] && [ -f "$BACKUP_PASSPHRASE_FILE" ] || { echo "BACKUP_PASSPHRASE_FILE missing" >&2; exit 1; }
[ -n "${BACKUP_PUBKEY:-}" ] && [ -f "$BACKUP_PUBKEY" ] || { echo "BACKUP_PUBKEY (trusted signing public key) missing" >&2; exit 1; }
[ -n "${RESTORE_ADMIN_URL:-}" ] || { echo "RESTORE_ADMIN_URL (migrator target URL) is required to set quarantine" >&2; exit 1; }
command -v psql >/dev/null || { echo "psql not found" >&2; exit 1; }
command -v gpg >/dev/null || { echo "gpg not found" >&2; exit 1; }

MANIFEST="$FILE.manifest.json"
[ -f "$MANIFEST" ] || { echo "signed manifest missing: $MANIFEST" >&2; exit 1; }
# Final acceptance §E freshness: the trusted index is REQUIRED unless the
# operator explicitly acknowledges a rollback (BACKUP_ALLOW_ROLLBACK=1).
# Restoring a correctly-signed OLD backup without the index comparison is
# exactly the rollback this boundary exists to price in.
if [ -z "${BACKUP_INDEX:-}" ] && [ "${BACKUP_ALLOW_ROLLBACK:-0}" != "1" ]; then
  echo "BACKUP_INDEX (trusted freshness index) is required, or BACKUP_ALLOW_ROLLBACK=1 for an explicit operator rollback decision" >&2; exit 1
fi
VERIFY_ARGS=(--artifact "$FILE" --manifest "$MANIFEST" --pubkey "$BACKUP_PUBKEY")
[ -n "${BACKUP_INDEX:-}" ] && VERIFY_ARGS+=(--index "$BACKUP_INDEX")
[ -n "${EXPECTED_BACKUP_ENV_ID:-}" ] && VERIFY_ARGS+=(--expected-env "$EXPECTED_BACKUP_ENV_ID")
[ "${BACKUP_ALLOW_ROLLBACK:-0}" = "1" ] && VERIFY_ARGS+=(--allow-rollback)
"$(dirname "$0")/verify-backup.sh" "${VERIFY_ARGS[@]}"

# TOCTOU guard (final acceptance §E, corrected): the expected digest comes
# from the VERIFIED MANIFEST (authenticated bytes), never from re-hashing
# $FILE after verification — re-hashing the file would bless a swap that
# landed between verify-backup.sh and the hash. Snapshot $FILE to a private
# temp copy and require the COPY's digest to equal the manifest digest, so
# the exact verified bytes are the bytes restored.
ARTIFACT_SHA=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['artifact_sha256'])" "$MANIFEST")
SNAP=$(mktemp)
trap 'rm -f "$SNAP"' EXIT
cp "$FILE" "$SNAP"
chmod 600 "$SNAP"
SNAP_SHA=$(sha256sum "$SNAP" | cut -d' ' -f1)
[ "$SNAP_SHA" = "$ARTIFACT_SHA" ] || { echo "artifact changed after verification (TOCTOU) — refusing" >&2; exit 1; }
gpg --batch --yes --pinentry-mode loopback \
    --passphrase-file "$BACKUP_PASSPHRASE_FILE" \
    --decrypt "$SNAP" | psql "$TARGET" -v ON_ERROR_STOP=1 -q

# Mandatory boundary: quarantine the restored DB before any app/worker start.
EPOCH=$(psql "$RESTORE_ADMIN_URL" -tA -v ON_ERROR_STOP=1 -c "SELECT recovery_set_quarantine('$ARTIFACT_SHA')")
echo "restore complete into isolated target; recovery quarantine SET (epoch=$EPOCH)"
echo "Financial execution stays suspended until recovery verification + maker-checker clearance (cmd/recovery-clear)."
