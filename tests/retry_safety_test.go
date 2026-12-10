package tests

import (
	"net/http"
	"sync"
	"testing"

	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/google/uuid"
)

// Manual-retry safety: a payout whose original outcome is UNRESOLVED
// (ambiguous/processing) can never be retried — the provider submission
// count must stay exactly 1 and funds stay reserved.
func TestRetryRefusedWhileOriginalUnresolved(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("retry-unresolved@example.com")
	h.paystack.succeedThenDropNextTransfer() // executed, response lost
	h.paystack.dropNextVerifyN(10)
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "processing" {
		t.Fatalf("status = %s, want processing (unresolved)", s)
	}
	if _, err := h.app.Payout.RetryPayout(h.ctx, uuid.MustParse(userID), pid); err == nil {
		t.Fatal("retry while unresolved: want error, got nil")
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack submissions = %d, want 1 (retry must not resubmit)", n)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify submissions = %d, want 0", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d, want reserved 10000000 (retry must not debit again)", got)
	}
	h.requireLedgerBalanced()
}

// Manual-retry safety: concurrent duplicate retries debit exactly once;
// exactly one new submission is made.
func TestConcurrentRetriesDebitAndSubmitOnce(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("retry-concurrent@example.com")
	h.paystack.failNextTransfer()
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed", s)
	}
	uid := uuid.MustParse(userID)
	ownerTok, _ := h.login("retry-concurrent@example.com")
	retryIntent := h.p14ApproveFor(t, ownerTok, "payout.retry.highrisk", payoutID, "retry-conc-intent-1")
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = h.app.Payout.RetryPayoutWithApproval(h.ctx, uid, pid, mustUUID(t, retryIntent))
		}(i)
	}
	wg.Wait()
	succeeded := 0
	for _, err := range errs {
		if err == nil {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("concurrent retries succeeded = %d, want exactly 1 (errs=%v)", succeeded, errs)
	}
	// Exactly one fresh reservation debit: 20M deposit - 10M reserved again.
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d, want 10000000 (single retry debit)", got)
	}
	h.drainJobs()
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status after retry job = %s, want success", s)
	}
	if n := h.paystack.transferCallCount(); n != 2 {
		t.Fatalf("paystack submissions = %d, want 2 (initial + one retry)", n)
	}
	if n := h.settleCount(payoutID); n != 1 {
		t.Fatalf("settle count = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

// Manual-retry safety: while a critical contradictory-evidence discrepancy
// is OPEN, RetryPayout refuses BEFORE debiting (409 at the API). After an
// administrator resolves the discrepancy, retry proceeds.
func TestRetryBlockedByContradictoryDiscrepancyUntilResolved(t *testing.T) {
	h := newRoutingHarness(t, nil)
	token, userID, payoutID := h.setupRoutingPayout("retry-contra@example.com")
	h.paystack.failNextTransfer()
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed", s)
	}
	// Provider later reports success for the failed attempt.
	var canonical string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT reference FROM payouts WHERE id=$1`, payoutID).Scan(&canonical)
	h.sendWebhook(map[string]any{"event": "transfer.success", "data": map[string]any{"id": 77, "reference": canonical, "status": "success"}})
	h.drainJobs()
	var discID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM financial_discrepancies WHERE kind='late_event_after_failover' AND entity_id=$1`, payoutID).Scan(&discID); err != nil {
		t.Fatalf("expected open contradictory discrepancy: %v", err)
	}
	// API retry is refused with 409 and no debit/submission.
	status, _, _ := h.do("POST", "/v1/payouts/"+payoutID+"/retry", nil, token, map[string]string{"Idempotency-Key": "retry-contra-1"})
	if status != http.StatusConflict {
		t.Fatalf("retry status = %d, want 409 contradictory_evidence", status)
	}
	if _, err := h.app.Payout.RetryPayout(h.ctx, uuid.MustParse(userID), pid); err == nil {
		t.Fatal("service retry: want ErrContradictoryEvidence, got nil")
	} else if !isContradictory(err) {
		t.Fatalf("service retry error = %v, want ErrContradictoryEvidence", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want 20000000 (no debit while blocked)", got)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack submissions = %d, want 1", n)
	}
	// Administrator resolves the discrepancy (out-of-band reconciliation
	// confirmed the original never executed).
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	adminToken, _ := h.login("retry-contra@example.com")
	resolveIntent := h.p14ApproveFor(t, adminToken, "discrepancy.resolve", discID, "retry-resolve-1")
	status, _, _ = h.do("POST", "/v1/admin/discrepancies/"+discID+"/resolve", map[string]any{
		"status": "resolved", "resolution": "provider confirmed original transfer never executed; manual retry authorized",
		"approval_intent_id": resolveIntent,
	}, adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("resolve status = %d, want 200", status)
	}
	// Owner session was revoked by the promotion bump; re-login for a live one.
	ownerTok2, _ := h.login("retry-contra@example.com")
	retryIntent2 := h.p14ApproveFor(t, ownerTok2, "payout.retry.highrisk", payoutID, "retry-after-resolve-1")
	if _, err := h.app.Payout.RetryPayoutWithApproval(h.ctx, uuid.MustParse(userID), pid, mustUUID(t, retryIntent2)); err != nil {
		t.Fatalf("retry after resolution: %v", err)
	}
	h.drainJobs()
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status after resolved retry = %s, want success", s)
	}
	if n := h.paystack.transferCallCount(); n != 2 {
		t.Fatalf("paystack submissions = %d, want 2", n)
	}
	if n := h.settleCount(payoutID); n != 1 {
		t.Fatalf("settle count = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

func isContradictory(err error) bool {
	return err != nil && err.Error() == payout.ErrContradictoryEvidence.Error()
}

// Webhook ordering: a late FAILED webhook arriving after a successful
// settlement must never release funds or change the outcome.
func TestLateFailedWebhookAfterSuccessIsIgnored(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("webhook-order@example.com")
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status = %s, want success", s)
	}
	var canonical string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT reference FROM payouts WHERE id=$1`, payoutID).Scan(&canonical)
	h.sendWebhook(map[string]any{"event": "transfer.failed", "data": map[string]any{"id": 88, "reference": canonical, "status": "failed"}})
	h.drainJobs()
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status after late failed webhook = %s, want success (terminal never rewound)", s)
	}
	if n := h.settleCount(payoutID); n != 1 {
		t.Fatalf("settle count = %d, want 1", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d, want settled 10000000 (no release on late failure)", got)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack submissions = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}
