# Backup and Restore Guide (Phase 7; updated Phase 20)

Date: 2026-12-06 · Scripts: `scripts/backup-postgres.sh`,
`scripts/restore-postgres.sh` (pg_dump/psql where available).

> **Phase 20 supersession:** the plaintext flow below is retained for local
> development only. Production backups MUST use the authenticated flow:
> `scripts/backup-encrypted.sh` (gpg + Ed25519-signed manifest, requires
> `BACKUP_SIGNING_KEY`/`BACKUP_KEY_ID`/`BACKUP_ENV_ID`),
> `scripts/verify-backup.sh` (strict verification incl. freshness), and
> `scripts/restore-encrypted.sh` (verify → restore isolated → set recovery
> quarantine). Keep signing keys, passphrases, and the trusted freshness
> index under independent operator custody. A `.sha256` sidecar alone
> is NOT authenticity.

## What is backed up

A full logical dump of the PostgreSQL database (schema + data):
users/KYC (fingerprints are HMACs, never raw identifiers), wallets and
the immutable ledger, payment intents/attempts, jobs, webhook events,
routing decisions, alerts and configuration tables. **Secrets are not in
the database** — JWT/HMAC/provider keys live in environment config
(`.env` / deployment secrets) and must be restored separately, by hand,
never from chat/logs. Losing `KYC_IDENTITY_HMAC_KEY` makes existing
fingerprints unverifiable even with a perfect DB restore (users would
need re-verification) — back it up with the same care as signing keys.

## Creating a backup

```bash
scripts/backup-postgres.sh ./backups
# writes paysplit-<UTC timestamp>.sql (0600) + .sha256 sidecar, verifies checksum
```

Requires `pg_dump` from PostgreSQL client tools. Copy the backup +
sidecar to off-host storage promptly (the script only writes locally).
On free-tier hosts, schedule via the host's cron/scheduler or a CI
scheduled workflow with secrets stored in the CI secret store — never
commit backups to git (`.gitignore` excludes `backups/`? add it if you
use a different path: treat every backup as credential-bearing because
it contains password hashes and identity fingerprints).

## Integrity verification

```bash
sha256sum -c backups/paysplit-<timestamp>.sql.sha256
```

The backup script verifies at write time; re-verify before any restore.

## Restoring (isolated first — always)

```bash
# 1. Create the isolated target database (empty), then migrate it:
DATABASE_URL=<isolated-url> AUTO_MIGRATE=true go run ./cmd/api & sleep 2; kill %1   # or: goose up
# 2. Restore the dump into it (script refuses the primary .env DATABASE_URL):
scripts/restore-postgres.sh backups/paysplit-<timestamp>.sql <isolated-url>
# 3. Verify (see DISASTER_RECOVERY_RUNBOOK.md): goose version, sentinel
#    counts, ledger balance, intents/jobs sanity via /v1/admin/health.
```

## Automated evidence in this repo

`TestPhase7BackupRestoreIsolated` (tests/phase7_test.go) starts two
isolated embedded PostgreSQL instances, migrates, seeds a sentinel user,
takes a logical backup and restores it into the second instance,
asserting the sentinel and migration version survive. The embedded
bundle ships no `pg_dump`/`psql`, so the test falls back to a
Go-generated logical SQL dump when the tools are absent (clearly logged);
with PostgreSQL client tools present it exercises the real
`pg_dump`/`psql` path. Both paths exclude nothing and touch no active DB.

## Recovery objectives

RTO/RPO are **targets** (see DISASTER_RECOVERY_RUNBOOK.md), not measured
SLAs: process crashes recover in minutes with RPO 0 (durable queue);
database loss recovers only as fast as a human runs the restore, with
RPO equal to backup age. Point-in-time recovery is **not** claimed.

## Free-tier notes

- Render/Supabase free Postgres: verify retention/backup features in the
  dashboard; do not rely on provider snapshots existing — keep your own
  logical backups off-host.
- Backup file contains password hashes/fingerprints: encrypt at rest in
  storage, restrict access, rotate on personnel changes.
