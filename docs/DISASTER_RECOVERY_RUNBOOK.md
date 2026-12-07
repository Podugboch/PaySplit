# Disaster Recovery Runbook (Phase 7)

Date: 2026-12-06 · Companion: BACKUP_AND_RESTORE_GUIDE.md,
INFRASTRUCTURE_RESILIENCE_ARCHITECTURE.md. Targets below are **objectives,
not measured guarantees**, unless marked verified.

## Recovery objectives (targets)

| Scenario | RTO target | RPO target |
|---|---|---|
| API/worker process crash | minutes (restart; leases expire ≤ `WORKER_LEASE_DURATION`, stale jobs reclaimed by maintenance loop) | 0 (durable queue/intents in PostgreSQL) |
| Single host loss | < 1 hour (redeploy + restore) | last backup (≤ 24h unless backups run hourly) |
| Database loss with logical backup | < 4 hours (provision DB → migrate → restore → verify) | last backup taken |
| Database loss without backup | unrecoverable for ledger history — prevention is the only control (frequent verified backups) | — |

Point-in-time recovery and automatic database failover are **not**
claimed: the free-tier PostgreSQL options in use do not provide them
unless the provider plan does (verify in the provider dashboard).

## Scenario playbooks

### API process down / unhealthy
1. Check `/healthz` (liveness) vs `/readyz` (DB) and `GET /v1/admin/health`
   from an admin token if any instance responds.
2. Restart/redeploy the API process; it is stateless (sessions/tokens are
   DB-backed; rate limits/circuit state are in PostgreSQL).
3. No data recovery needed. In-flight requests fail client-side and are
   safely retryable (idempotency keys where applicable).

### Worker down / jobs accumulating
1. Confirm queue depth via admin health (`queue.by_status`, oldest pending).
2. Start/repair a worker. Expired leases are reclaimed automatically
   (`ReclaimStale` every 30s); jobs resume with fencing tokens — a zombie
   worker cannot complete them (fenced writes rejected).
3. Dead-letter jobs (`status='dead'`): review via admin worker endpoints,
   replay only after the underlying cause is fixed.

### Database unavailable
1. `/readyz` fails; API returns 503s for DB-backed endpoints (fail-closed
   rate limiter included). Provider webhooks keep being accepted? No —
   webhook ingestion is DB-backed and will 500/queue at the provider;
   providers retry per their schedules.
2. Restore connectivity (provider incident) — pools recover automatically
   (health checks recycle dead conns), no restart strictly required.
3. If the database itself is lost: follow BACKUP_AND_RESTORE_GUIDE.md.

### Corrupt or partially restored data
1. Stop API + workers (prevent writes).
2. Restore the latest verified backup into an **isolated** database.
3. Verify: goose version, sentinel queries, ledger balance
   (`ledger.Service.Reconcile` via admin tooling/tests), counts of
   payment intents by state, queued jobs.
4. Only then promote: repoint `DATABASE_URL` (API+worker) at the restored
   database, run migrations, start workers, watch reconciliation of
   unresolved intents (they resume by verification via owning providers,
   never resubmission).

### Queued jobs / unresolved intents after restore
- Queued/running jobs in the backup resume via normal claiming; expired
  leases are reclaimed automatically.
- Intents in `submitted`/`processing`/`unknown` reconcile via their
  owning provider only (existing Phase 1 behaviour); ambiguous outcomes
  stay reserved pending authoritative answers — never force-settle.

## Verification after any recovery

- `GET /v1/admin/health`: database ok, migration version = latest,
  queue/intents/webhooks counts sane, no new critical alerts.
- Run one canary: login → KYC status → wallet read (no financial writes).
- Ledger balance check passes; open discrepancies match pre-incident
  admin health snapshot if available.

## Backup discipline (minimum)

- `scripts/backup-postgres.sh` daily to off-host storage (0600 files,
  sha256 sidecar verified at write time and before restore).
- Monthly restore drill into an isolated DB (this repository's
  `TestPhase7BackupRestoreIsolated` covers the mechanism in CI/dev;
  production drills use the script pair).
- Never restore over the active database without the playbook above and
  a fresh backup of the current state first.
