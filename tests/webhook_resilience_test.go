package tests

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/webhook"
	"github.com/google/uuid"
)

func (h *harness) webhookEventID(reference string) string {
	h.t.Helper()
	var id string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM webhook_events WHERE event_id LIKE '%' || $1 ORDER BY received_at DESC LIMIT 1`, reference).Scan(&id); err != nil {
		h.t.Fatalf("webhook event %s: %v", reference, err)
	}
	return id
}

func (h *harness) webhookStatus(reference string) string {
	h.t.Helper()
	var status string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status FROM webhook_events WHERE event_id LIKE '%' || $1 ORDER BY received_at DESC LIMIT 1`, reference).Scan(&status); err != nil {
		h.t.Fatalf("webhook status %s: %v", reference, err)
	}
	return status
}

// A valid webhook is acknowledged only after the event and its job are
// persisted, and it is not processed synchronously.
func TestWebhookPersistedThenProcessedAsynchronously(t *testing.T) {
	h := newHarness(t)
	email := "async-hook@example.com"
	h.registerAndLogin(email)
	h.sendDeposit("async_ref", 5_000_000, email)

	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'async_ref'`); n != 0 {
		t.Fatalf("deposit processed synchronously: %d", n)
	}
	if s := h.webhookStatus("async_ref"); s != "processing" {
		t.Fatalf("webhook status = %s, want processing", s)
	}
	if n := h.count(`SELECT COUNT(*) FROM jobs j JOIN webhook_events we ON we.job_id = j.id
		WHERE we.event_id LIKE '%async_ref' AND j.status = 'queued'`); n != 1 {
		t.Fatalf("webhook job = %d", n)
	}
	h.drainJobs()
	if s := h.webhookStatus("async_ref"); s != "processed" {
		t.Fatalf("webhook status after drain = %s", s)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'async_ref'`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
}

// Duplicate delivery is stored once and processed once.
func TestDuplicateWebhookDelivery(t *testing.T) {
	h := newHarness(t)
	email := "dup-hook@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.sendDeposit("dup_hook_ref", 1_000_000, email)
	h.sendDeposit("dup_hook_ref", 1_000_000, email)
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM webhook_events WHERE event_id LIKE '%dup_hook_ref'`); n != 1 {
		t.Fatalf("webhook events = %d", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'dup_hook_ref'`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 1_000_000 {
		t.Fatalf("collection = %d", got)
	}
}

// Out-of-order delivery: a stale transfer.failed after transfer.success must
// not undo a settled payout, and a late success after failure must not re-credit.
func TestOutOfOrderWebhookDelivery(t *testing.T) {
	h := newHarness(t)
	email := "ooo@example.com"
	_, userID := setupPayoutCase(t, h, email)
	h.sendDeposit("ooo_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "ooo_ref")
	h.drainJobs()
	_, reference := h.payoutRow()

	h.sendWebhook(map[string]any{"event": "transfer.success", "data": map[string]any{"id": 2, "reference": reference, "status": "success"}})
	h.sendWebhook(map[string]any{"event": "transfer.failed", "data": map[string]any{"id": 3, "reference": reference, "status": "failed"}})
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("payout was rewound by a stale failure")
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d", got)
	}
	h.requireLedgerBalanced()
}

// A persisted webhook whose job died is requeued by the stale-webhook sweep.
func TestWebhookPersistenceWithApplicationFailure(t *testing.T) {
	h := newHarness(t)
	email := "hook-fail@example.com"
	h.registerAndLogin(email)
	h.sendDeposit("hook_fail_ref", 2_000_000, email)
	id := h.webhookEventID("hook_fail_ref")

	// Simulate the job dying without processing the event.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE jobs SET status = 'dead' WHERE id = (SELECT job_id FROM webhook_events WHERE id = $1)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE webhook_events SET updated_at = now() - interval '20 minutes' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	n, err := h.app.Webhooks.RequeueStale(h.ctx, time.Now().Add(-10*time.Minute), 10)
	if err != nil || n != 1 {
		t.Fatalf("requeue stale = %d, %v", n, err)
	}
	h.drainJobs()
	if s := h.webhookStatus("hook_fail_ref"); s != "processed" {
		t.Fatalf("status = %s", s)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'hook_fail_ref'`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
}

// A database failure while processing keeps the event durable and retryable.
func TestWebhookDatabaseFailureIsRetryable(t *testing.T) {
	h := newHarness(t)
	email := "hook-db@example.com"
	h.registerAndLogin(email)
	h.sendDeposit("hook_db_ref", 3_000_000, email)
	id, err := uuid.Parse(h.webhookEventID("hook_db_ref"))
	if err != nil {
		t.Fatal(err)
	}
	// Force a database failure while applying the event.
	if _, err := h.db.Pool.Exec(h.ctx, `ALTER TABLE salary_deposits RENAME TO salary_deposits_hidden`); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Webhooks.ProcessEvent(h.ctx, id); err == nil {
		t.Fatal("expected database failure")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `ALTER TABLE salary_deposits_hidden RENAME TO salary_deposits`); err != nil {
		t.Fatal(err)
	}
	if s := h.webhookStatus("hook_db_ref"); s != "failed" {
		t.Fatalf("status = %s, want failed", s)
	}
	// The job retries and the event is processed exactly once.
	h.drainJobs()
	if s := h.webhookStatus("hook_db_ref"); s != "processed" {
		t.Fatalf("status after retry = %s", s)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'hook_db_ref'`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
}

// Invalid signatures are rejected before anything is stored.
func TestWebhookSignatureRejectedBeforeStorage(t *testing.T) {
	h := newHarness(t)
	raw := []byte(`{"event":"charge.success","data":{"reference":"unsigned_ref","amount":100}}`)
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", bytes.NewReader(raw))
	req.Header.Set("X-Paystack-Signature", "deadbeef")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if n := h.count(`SELECT COUNT(*) FROM webhook_events WHERE event_id LIKE '%unsigned_ref'`); n != 0 {
		t.Fatal("unsigned webhook was stored")
	}
}

// Manual replay of an already-processed event is refused.
func TestWebhookReplaySafety(t *testing.T) {
	h := newHarness(t)
	email := "replay@example.com"
	h.registerAndLogin(email)
	h.sendDeposit("replay_ref", 4_000_000, email)
	h.drainJobs()
	id, _ := uuid.Parse(h.webhookEventID("replay_ref"))
	if err := h.app.Webhooks.Replay(h.ctx, id); err == nil || !strings.Contains(err.Error(), "already processed") {
		t.Fatalf("replay = %v, want refusal", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference = 'replay_ref'`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
}

var _ = webhook.JobProcessWebhook
var _ = paystack.SignWebhook
var _ = json.Marshal
