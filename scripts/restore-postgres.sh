#!/usr/bin/env bash
# Restore a PaySplit logical backup into an ISOLATED database.
# Usage: scripts/restore-postgres.sh <backup.sql> <target-database-url>
# Safety: refuses to run when the target looks like the primary DATABASE_URL
# from .env. Never restores over the active development database by accident:
# pass the isolated target URL explicitly as $2.
set -euo pipefail

FILE="${1:-}"
TARGET="${2:-}"
if [ -z "$FILE" ] || [ -z "$TARGET" ]; then
  echo "usage: $0 <backup.sql> <isolated-target-database-url>" >&2
  exit 1
fi
if [ -f .env ]; then
  PRIMARY=$(grep -E '^DATABASE_URL=' .env | tail -1 | cut -d= -f2- | tr -d '"')
  if [ "$TARGET" = "$PRIMARY" ]; then
    echo "refusing to restore over the primary DATABASE_URL from .env" >&2
    exit 1
  fi
fi
[ -f "$FILE" ] && [ -f "$FILE.sha256" ] && sha256sum -c "$FILE.sha256" || {
  echo "backup checksum file missing or invalid: $FILE.sha256" >&2; exit 1; }
command -v psql >/dev/null || { echo "psql not found (install postgresql-client)" >&2; exit 1; }
psql "$TARGET" -v ON_ERROR_STOP=1 -q -f "$FILE"
echo "restore complete into isolated target"
