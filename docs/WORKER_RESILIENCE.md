# Worker Resilience

The background worker (`internal/worker`) runs financial jobs from a PostgreSQL-backed queue. This document describes the Phase 2 hardening: leases, heartbeats, fencing, stale-job recovery, graceful shutdown and dead letters.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `WORKER_CONCURRENCY` | `4` | Number of job loops per worker process |
| `WORKER_POLL_INTERVAL` | `1s` | Idle poll interval |
| `WORKER_LEASE_DURATION` | `1m` | How long a claimed job stays owned without a heartbeat |
| `WORKER_HEARTBEAT_INTERVAL` | `20s` | Heartbeat period (must be shorter than the lease) |
| `WORKER_DRAIN_TIMEOUT` | `30s` | Maximum time in-flight jobs may run after shutdown starts |
| `JOB_MAX_ATTEMPTS` | `5` | Retry cap before a job becomes dead-letter |

## Lease, heartbeat and fencing

- `Queue.Claim` (`internal/worker/queue.go`) claims a job with `FOR UPDATE SKIP LOCKED`, sets `lease_expires_at`, and increments `fencing_token`. Each claim therefore has a strictly larger token than any previous claim.
- While a handler runs, `Runner.heartbeatLoop` calls `Queue.Heartbeat` periodically to extend the lease. The heartbeat is only accepted while `locked_by` and `fencing_token` still match.
- `Queue.Complete` and `Queue.Fail` are fenced: they update only when `status = 'running' AND locked_by = $worker AND fencing_token = $token`. A worker that lost its lease receives `ErrLeaseLost` and can no longer change the job.
- `Queue.ReclaimStale` requeues (or dead-letters, at the attempt cap) jobs whose lease expired, and bumps the fencing token again, so the original worker is permanently fenced out.

## Why reclaiming cannot duplicate a financial operation

Fencing protects queue state, but the stronger guarantee comes from financial idempotency in the handlers themselves:

- Salary deposit processing locks the deposit row and skips terminal states (`ProcessSalaryDeposit`).
- Payout processing persists the payment intent as `submitted` **before** the provider call and only submits when the intent is `created` under a row lock (`ProcessPayout`).
- Ledger transactions use unique references (`payout_settle:<id>`, `payout_reserve:<id>`), so a second settle is rejected by the database.
- Provider transfers reuse a stable per-attempt reference, so the provider itself deduplicates.

A resumed crashed worker can therefore at worst repeat an idempotent operation, never a second transfer or ledger posting. Tests: `TestWorkerCrashAfterClaimIsReclaimedAndFenced`, `TestWorkerCrashDuringFinancialProcessingRecoversOnce`.

## Graceful shutdown

`Runner.Run` returns when the context is cancelled and waits for in-flight handlers up to `WORKER_DRAIN_TIMEOUT`. Handlers receive a detached context, so they finish their transactional work instead of being killed mid-transaction. Completion writes use a separate short-lived context so a fenced `Fail`/`Complete` still happens after cancellation. Test: `TestGracefulShutdownDrainsInFlight`.

## Backoff and dead letters

- `Queue.Fail` requeues with exponential backoff (`backoffFor`: 5s doubling, capped at 10 minutes) plus up to 20% jitter (`jitteredBackoff`) to avoid retry storms across workers.
- When attempts reach `max_attempts`, the job becomes `dead` with `last_error`.
- Operators inspect dead jobs via `GET /v1/admin/jobs` and requeue via `POST /v1/admin/jobs/{id}/requeue` (`Queue.RequeueDead`). Every reclaim and requeue is written to the immutable `job_events` audit table.

## Known limitations

- A handler that loses its lease mid-execution is fenced from queue writes, but it is not force-killed; safety relies on handler idempotency as described above.
- The heartbeat does not cancel the handler on lease loss; it only stops renewing.
- Multi-worker tests run in-process against one PostgreSQL; they are not distributed-network tests.
