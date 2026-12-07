# Incident Response Runbook (Phase 7)

Date: 2026-12-06 · Start from `GET /v1/admin/health` and
`GET /v1/admin/alerts?status=open`. Severity guide: **critical** =
financial records at risk or money movement impaired; **warning** =
degraded but safe.

## DB down (`db_down` critical)
API is fail-closed (auth endpoints included). Check Postgres/provider
status; pools self-recover when it returns. If the database is lost,
switch to DISASTER_RECOVERY_RUNBOOK.md immediately. Do not hand-edit
financial tables.

## Provider unavailable/degraded
Health probes mark the provider; circuit breakers open after threshold
failures and half-open probe after recovery. **No automatic failover
occurs** (disabled by policy): payouts stay queued/intents stay with the
original provider. Actions: confirm provider status page; wait for
half-open recovery or fix credentials/IP allowlist; do not force
provider status via admin endpoints except the audited disable switch
in a genuine provider-integrity incident.

## Stuck intents (`stuck_intents` critical)
Unknown/submitted intents older than 15m. They are safe (funds reserved,
owned by their provider). Actions: check provider status for the owning
provider; reconciliation will resolve by verification only. Never
resubmit manually, never move an intent between providers.

## Critical discrepancies (`critical_discrepancies` critical)
Open critical `financial_discrepancies` (e.g. late success after terminal
failure) block further automatic submission for affected intents by
design. Actions: review in `/v1/admin/discrepancies`, reconcile
out-of-band with the provider, resolve with a recorded resolution.
Do not force-settle from webhook evidence alone; ledger corrections are
compensating entries only via existing audited admin flows.

## Queue backlog / dead letters
Backlog warning: scale workers (safe — claims are fenced) or fix the
failing dependency. Dead letters: inspect the job payload/error in
admin worker endpoints, fix cause, then replay (controlled replay
resets attempts under fencing). Never replay blindly in a loop.

## Webhook failures (warning)
Check signature secret rotation (`*_WEBHOOK_SECRET`), provider delivery
dashboard, and clock skew (Bytid 5-minute window). Failed events are
retained and requeue automatically until attempt caps; transactions are
still discoverable via reconciliation.

## Reconciliation failures (critical)
Latest run failed for payouts/deposits. Check provider connectivity and
run cursors; rerunning reconciliation is idempotent (deposit/payout
exactly-once keys). Do not edit cursors by hand.

## Funding stale/unknown (warning, routing enabled only)
Secondary funding snapshots are fetched live from provider APIs; stale
means the fetch is failing or the snapshot aged out. Secondary stays
ineligible (fail-closed) until fresh provider-verified funding returns.
Operator-entered snapshots can never authorize failover — do not attempt
to use them as a workaround.

## Suspected credential/identity compromise
Revoke the secret at the provider, rotate (`JWT_SECRET` rotation
invalidates access tokens; `KYC_IDENTITY_HMAC_KEY` rotation follows
KYC_REVERIFICATION_RUNBOOK.md), review `audit_logs`, and treat any
tier-awarded KYC that cannot be re-bound under current rules as revoked
pending re-verification. Never paste secrets into tickets/chats/logs.
