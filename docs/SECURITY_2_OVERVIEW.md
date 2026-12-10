# PaySplit Security 2.0 Overview

This document summarizes the security hardening implemented in this codebase.
It describes what the software implements; it does not describe any particular
deployment. Production provisioning — database certificates, restricted-role
cutover, off-host backup custody, network/WAF configuration, and operational
staffing — remains the operator's responsibility, and nothing here should be
read as a production-readiness or compliance claim.

## Identity and sessions

- Server-side, database-backed sessions with durable revocation: logout,
  password change, suspension, and account token-version changes revoke
  access immediately rather than waiting for token expiry.
- Distributed, database-backed login throttling shared across instances.

## Data protection and database privileges

- Authenticated encryption (AES‑GCM) of sensitive records under a versioned
  keyring that retains historical keys for readability of older records.
- Least‑privilege PostgreSQL roles for the API, worker, reporting, and
  migrator functions (`scripts/postgres_roles.sql`), with runtime roles
  denied direct writes to append‑only financial and audit tables.

## Authorization and audit

- Granular role/permission checks on administrative routes.
- Maker‑checker approval intents for sensitive operations, with single‑use,
  expiring evidence consumed transactionally.
- Append‑only, hash‑chained audit events written in the same transaction as
  the action they record.

## Authentication assurance

- MFA enrollment and verification (TOTP and WebAuthn), recovery codes, and
  operation‑bound step‑up evidence for sensitive actions, with replay
  protection on challenges and codes.

## Risk controls

- Deterministic, versioned risk policies evaluated at submission time with
  velocity reservations, hard prohibitions, and fail‑closed behavior when a
  policy cannot be evaluated.

## Provider and webhook integrity

- Dual‑secret webhook signature verification during secret rotation,
  idempotent webhook processing, conflict containment instead of fabrication,
  and DNS‑safe outbound dialing for provider calls.

## Financial integrity

- Controlled ledger posting profiles, a read‑only integrity monitor,
  worker fencing tokens and lease‑based claiming, and explicit execution
  origin recording for every financial mutation — so ambiguous provider
  outcomes are reconciled against the original provider rather than blindly
  retried or failed over.

## Supply chain and perimeter

- SHA‑pinned CI actions and pinned scanner versions (secret scanning,
  vulnerability scanning, static analysis, container/filesystem scanning),
  SBOM generation, reproducible release binaries, and least‑privilege
  workflow permissions.
- Production requires authenticated database TLS with certificate and
  hostname verification (`sslmode=verify-full`); strict security headers;
  trusted‑proxy handling that ignores spoofable forwarding headers.

## Backup and recovery

- Authenticated, encrypted logical backups: `pg_dump` streamed into GPG
  AES‑256 encryption with an Ed25519‑signed canonical manifest binding the
  artifact digest, environment, database/migration versions, and a
  freshness sequence (`scripts/backup-encrypted.sh`,
  `scripts/verify-backup.sh`).
- Restores stage into an isolated database and start in recovery quarantine:
  financial execution stays suspended until restored authority is invalidated
  and an operator clearance is recorded (`scripts/restore-encrypted.sh`,
  `cmd/recovery-clear`, `cmd/recovery-verify`).
- Optional signed audit‑chain checkpoints anchored outside the database
  (`cmd/audit-anchor`) for independent detection of audit rewriting or
  truncation.

## Verification

The test suite exercises these controls against real PostgreSQL instances,
including restricted‑role lifecycles, staged migrations, race conditions,
crash recovery, and end‑to‑end backup/restore drills. See
`docs/BACKUP_AND_RESTORE_GUIDE.md` for the operational backup flow.
