# Webhook Resilience

Paystack and Bytid callbacks are financial inputs. The Phase 2 design makes ingestion durable and processing asynchronous, while keeping the existing exactly-once financial semantics.

## Ingestion flow

1. `webhook.Handler.paystack` (`internal/webhook/handler.go`) reads the raw body (1 MiB cap).
2. `webhook.Service.HandlePaystack` verifies the `X-Paystack-Signature` HMAC-SHA512 against the raw body **before** anything is stored. Invalid signatures return 401 and leave no trace.
3. In a single database transaction, `Repository.Record` inserts the event (`webhook_events`, unique on `provider + event_id`, storing the raw payload) and `Queue.EnqueueReturningID` creates its `process_webhook` job. The event row is linked to the job.
4. The HTTP handler returns 200 only after that transaction commits. A 500 tells Paystack to retry.

## Processing flow

- The worker executes `process_webhook`, which calls `webhook.Service.ProcessEvent`.
- Processed events are acknowledged without reprocessing (duplicate delivery).
- A processing failure marks the event `failed` and returns the error, so the job retries with backoff. The attempt counter is bounded by `JOB_MAX_ATTEMPTS`.
- `Service.RequeueStale` (run every minute by the worker) re-enqueues events stuck in `processing`/`failed` whose job is missing or dead, so a crash between storage and processing cannot strand an event.
- `POST /v1/admin/webhooks/{id}/replay` manually re-enqueues a non-processed event. Already-processed events are refused: replaying financial effects is never done blindly.

## Duplicate and out-of-order events

- Duplicates: unique `(provider, event_id)` plus idempotent downstream operations (deposit unique reference, intent guarded transitions, ledger unique references).
- Out-of-order: financial state transitions only move forward. A stale `transfer.failed` after a settled `transfer.success` is ignored by `completePayout`/`failPayout` terminal guards. A late success after a confirmed failure is logged and recorded in `payment_intent_events` for manual review, never re-credited. Tests: `TestDuplicateWebhookDelivery`, `TestOutOfOrderWebhookDelivery`, `TestLateSuccessWebhookAfterFailureDoesNotRecredit`.

## Metrics and audit

- Structured logs: `webhook_persisted`, `webhook_processed`, `webhook_processing_failed`.
- Persistent state: `webhook_events` (status, attempts, error, job link).
- Immutable audit: `payment_intent_events`, `job_events`, `discrepancy_events`.

## Known limitations

- Webhook processing is asynchronous, so the provider sees 200 once the event is stored, not once it is applied; failures are handled by job retry and the stale sweep.
- There is a single webhook endpoint per provider; there is no secret rotation yet.
- Bytid webhooks keep their existing synchronous, idempotent handling (KYC has no money movement).
