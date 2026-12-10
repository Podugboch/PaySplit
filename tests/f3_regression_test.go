package tests

import (
	"testing"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/google/uuid"
)

// F3 regression (audit §4B/F3): an HTTP-200 envelope failure on transfer
// initiation (status:false) must be classified ambiguous at the provider
// layer — never terminal, never a failover trigger — whatever the free-text
// message says. The obligation stays attached to the original provider
// with funds reserved, and reconciliation through that provider can never
// produce a second-provider submission.
func TestF3EnvelopeFailuresAreAmbiguousNeverFailOver(t *testing.T) {
	cases := []struct{ name, msg string }{
		{"currently_being_processed", "Transaction currently being processed, please re-query the transaction status"},
		{"unknown_message", "ZQX unexpected frobnicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRoutingHarness(t, nil)
			_, userID, payoutID := h.setupRoutingPayout("f3-env-" + tc.name + "@example.com")
			h.paystack.envelopeFailNextTransfer(tc.msg)
			pid := uuid.MustParse(payoutID)
			if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
				t.Fatalf("process: %v", err)
			}
			if s := h.payoutStatus(payoutID); s != "processing" {
				t.Fatalf("status = %s, want processing (funds reserved)", s)
			}
			var intentState string
			_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM payment_intents WHERE payout_id=$1`, payoutID).Scan(&intentState)
			if intentState != "unknown" {
				t.Fatalf("intent = %s, want unknown (ambiguous, attached to paystack)", intentState)
			}
			if n := h.paystack.transferCallCount(); n != 1 {
				t.Fatalf("paystack submissions = %d, want 1", n)
			}
			if n := h.monnify.transferCallCount(); n != 0 {
				t.Fatalf("monnify submissions = %d, want 0 (ambiguous must never fail over)", n)
			}
			if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
				t.Fatalf("collection = %d, want reserved 10000000", got)
			}
			if n := h.settleCount(payoutID); n != 0 {
				t.Fatalf("settle count = %d, want 0", n)
			}
			// Reconciliation via the ORIGINAL provider only; still no
			// second-provider submission is possible.
			if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes' WHERE payout_id=$1`, payoutID); err != nil {
				t.Fatal(err)
			}
			if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if n := h.monnify.transferCallCount(); n != 0 {
				t.Fatalf("monnify submissions after reconcile = %d, want 0", n)
			}
			if n := h.count(`SELECT COUNT(*) FROM provider_funding_reservations WHERE provider='paystack' AND status='active'`); n != 1 {
				t.Fatalf("active paystack funding reservations = %d, want 1 (held while ambiguous)", n)
			}
			h.requireLedgerBalanced()
		})
	}
}

// F3 regression: Monnify PENDING_AUTHORIZATION (MFA) after a proven
// pre-submission reroute stays processing on Monnify — never settled,
// never failed over, never resubmitted.
func TestF3MonnifyPendingAuthorizationStaysProcessing(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.BreakerFailureThreshold = 1 })
	tripPaystackCircuit(t, h, "f3-mfa-trip@example.com")
	_, userID, payoutID := h.setupRoutingPayout("f3-mfa@example.com")
	h.monnify.pendingAuthorizationNext()
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "processing" {
		t.Fatalf("status = %s, want processing (MFA pending)", s)
	}
	var intentState, provider string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state, provider FROM payment_intents WHERE payout_id=$1`, payoutID).Scan(&intentState, &provider)
	if intentState != "processing" || provider != "monnify" {
		t.Fatalf("intent = %s/%s, want processing/monnify (attached to original provider)", intentState, provider)
	}
	if n := h.monnify.transferCallCount(); n != 1 {
		t.Fatalf("monnify submissions = %d, want 1", n)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack submissions = %d, want 1 (trip payout only)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM payment_attempts a JOIN payment_intents i ON i.id=a.intent_id WHERE i.payout_id=$1`, payoutID); n != 1 {
		t.Fatalf("attempts = %d, want 1 (no failover attempt after MFA pending)", n)
	}
	if n := h.settleCount(payoutID); n != 0 {
		t.Fatalf("settle count = %d, want 0", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d, want reserved 10000000", got)
	}
	h.requireLedgerBalanced()
}

// F3 regression: a REVERSED transfer result must never trigger a
// cross-provider resubmission; it follows the reversal/failure path.
func TestF3ReversedTransferNeverFailsOver(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("f3-reversed@example.com")
	h.paystack.setNextTransferStatus("reversed")
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed (reversed before settlement)", s)
	}
	var intentState string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM payment_intents WHERE payout_id=$1`, payoutID).Scan(&intentState)
	// Reversal before settlement follows the failure path (funds released);
	// the intent records failed, never a second-provider attempt.
	if intentState != "failed" {
		t.Fatalf("intent = %s, want failed", intentState)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack submissions = %d, want 1", n)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify submissions = %d, want 0 (reversed must never fail over)", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want released 20000000", got)
	}
	if n := h.settleCount(payoutID); n != 0 {
		t.Fatalf("settle count = %d, want 0", n)
	}
	h.requireLedgerBalanced()
}

// F3 regression: an explicit USER retry after a terminal failure remains
// possible (fresh funds reservation by user action) via a new attempt on
// the selected provider — while automatic processing never resubmits.
// The retry must not create a second-provider submission in the same
// invocation: exactly one new submission, to Paystack here.
func TestF3ExplicitUserRetryAfterTerminalFailure(t *testing.T) {
	h := newRoutingHarness(t, nil)
	token, userID, payoutID := h.setupRoutingPayout("f3-retry@example.com")
	h.paystack.failNextTransfer()
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed", s)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls = %d, want 0 (no automatic failover)", n)
	}
	// Explicit user retry through the public API (Phase 14 dual-gated).
	retryIntent := h.p14ApproveFor(t, token, "payout.retry.highrisk", payoutID, "f3-retry-intent-1")
	if _, err := h.app.Payout.RetryPayoutWithApproval(h.ctx, uuid.MustParse(userID), pid, mustUUID(t, retryIntent)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	// The queued manual_retry job must be marked as an explicit retry.
	if n := h.count(`SELECT COUNT(*) FROM jobs WHERE type='process_payout' AND payload::text LIKE '%manual_retry%'`); n != 1 {
		t.Fatalf("manual_retry jobs = %d, want 1", n)
	}
	h.drainJobs()
	_ = token
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status after explicit retry = %s, want success", s)
	}
	if n := h.paystack.transferCallCount(); n != 2 {
		t.Fatalf("paystack submissions = %d, want 2 (initial + explicit retry)", n)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify submissions = %d, want 0 (retry is not cross-provider failover)", n)
	}
	if n := h.settleCount(payoutID); n != 1 {
		t.Fatalf("settle count = %d, want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM payment_attempts a JOIN payment_intents i ON i.id=a.intent_id WHERE i.payout_id=$1`, payoutID); n != 2 {
		t.Fatalf("attempts = %d, want 2", n)
	}
	h.requireLedgerBalanced()
}

// F3/F6 regression: persisted contradictory evidence (critical discrepancy
// for the payout) blocks ALL further automatic submission — no retry, no
// failover — until an administrator reconciles manually.
func TestF3ContradictoryEvidenceBlocksResubmission(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, _, payoutID := h.setupRoutingPayout("f3-contra@example.com")
	var uid, ref string
	var amount int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT user_id, reference, amount_kobo FROM payouts WHERE id=$1`, payoutID).Scan(&uid, &ref, &amount); err != nil {
		t.Fatal(err)
	}
	var intentID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_intents (user_id, payout_id, kind, state, amount_kobo, provider, provider_reference, last_error)
		VALUES ($1,$2,'payout','failed',$3,'paystack',$4,'terminal_failure') RETURNING id`, uid, payoutID, amount, ref).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	ec := "terminal_failure"
	var attemptID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_attempts (intent_id, attempt_no, provider, provider_reference, state, error_class, outcome_classification)
		VALUES ($1,1,'paystack',$2,'failed',$3,'terminal_failure') RETURNING id`, intentID, ref, ec).Scan(&attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET current_attempt_id=$2 WHERE id=$1`, intentID, attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, reference, severity, detail, status)
		VALUES ('late_event_after_failover','payout',$1,$2,'critical','late success after terminal failure; manual review required','open')`, payoutID, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payouts SET status='processing' WHERE id=$1`, payoutID); err != nil {
		t.Fatal(err)
	}
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err == nil {
		t.Fatal("process: want error (contradictory evidence blocks submission), got nil")
	}
	if s := h.payoutStatus(payoutID); s != "processing" {
		t.Fatalf("status = %s, want processing (funds remain reserved pending manual review)", s)
	}
	if n := h.paystack.transferCallCount() + h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("provider submissions = %d, want 0", n)
	}
	if n := h.settleCount(payoutID); n != 0 {
		t.Fatalf("settle count = %d, want 0", n)
	}
	h.requireLedgerBalanced()
}
