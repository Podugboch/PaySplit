#!/usr/bin/env bash
# Logical PostgreSQL backup for PaySplit (Phase 7).
# Usage: scripts/backup-postgres.sh [output-dir]
# Requires: pg_dump (PostgreSQL client tools), DATABASE_URL env (or .env).
# Produces <output-dir>/paysplit-<timestamp>.sql plus .sha256.
# Never prints the connection string; credentials stay in env/DB URL only.
set -euo pipefail

OUT_DIR="${1:-./backups}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR" 2>/dev/null || true

if [ -z "${DATABASE_URL:-}" ] && [ -f .env ]; then
  DATABASE_URL=$(grep -E '^DATABASE_URL=' .env | tail -1 | cut -d= -f2- | tr -d '"')
fi
if [ -z "${DATABASE_URL:-}" ]; then
  echo "DATABASE_URL is not set" >&2
  exit 1
fi
command -v pg_dump >/dev/null || { echo "pg_dump not found (install postgresql-client)" >&2; exit 1; }

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
FILE="$OUT_DIR/paysplit-$STAMP.sql"
pg_dump --no-owner --no-privileges -f "$FILE" "$DATABASE_URL"
chmod 600 "$FILE"
sha256sum "$FILE" > "$FILE.sha256"
echo "backup written: $FILE"
sha256sum -c "$FILE.sha256"
