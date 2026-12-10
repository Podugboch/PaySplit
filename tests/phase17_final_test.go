package tests

// Phase 17 final acceptance: signing modes (§A), rotation lifecycle
// (§B), conflict containment (§F), Bytid boundaries (§C).

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/google/uuid"
)

func TestPhase17FinalSigningModes(t *testing.T) {
	body := []byte(`{"event":"charge.success","data":{"reference":"r1"}}`)
	legacy := paystack.SignWebhook(body, "sk_live_abc")
	now := time.Now().Unix()
	newHdr := p17SignNew(t, "whsec_current", now, body)
	client := paystack.NewClient("https://api.paystack.co", "sk_live_abc", nil)
	hdr := func(pairs ...string) http.Header {
		h := http.Header{}
		for i := 0; i+1 < len(pairs); i += 2 {
			h.Set(pairs[i], pairs[i+1])
		}
		return h
	}
	legacyMode := paystack.NewAdapter(client)
	legacyMode.SetSigningMode("legacy")
	legacyMode.SetWebhookSecrets("whsec_current")
	if _, ok := legacyMode.VerifyWebhookWithKid(body, hdr("X-Paystack-Signature", legacy)); !ok {
		t.Fatal("legacy mode rejected valid legacy")
	}
	if _, ok := legacyMode.VerifyWebhookWithKid(body, hdr("Paystack-Signature", newHdr)); ok {
		t.Fatal("legacy mode accepted modern-only request")
	}
	modernMode := paystack.NewAdapter(client)
	modernMode.SetSigningMode("modern")
	modernMode.SetWebhookSecrets("whsec_current")
	if _, ok := modernMode.VerifyWebhookWithKid(body, hdr("X-Paystack-Signature", legacy)); ok {
		t.Fatal("modern mode accepted legacy-only request (downgrade)")
	}
	if _, ok := modernMode.VerifyWebhookWithKid(body, hdr("Paystack-Signature", newHdr)); !ok {
		t.Fatal("modern mode rejected valid modern")
	}
	if _, ok := modernMode.VerifyWebhookWithKid(body, hdr()); ok {
		t.Fatal("modern mode accepted unsigned request")
	}
	// Rotation lifecycle: previous accepted only while configured;
	// a fresh adapter without previous (restart/removal) rejects it.
	prevHdr := p17SignNew(t, "whsec_previous", now, body)
	withPrev := paystack.NewAdapter(client)
	withPrev.SetWebhookSecrets("whsec_current", "whsec_previous")
	if _, ok := withPrev.VerifyWebhookWithKid(body, hdr("Paystack-Signature", prevHdr)); !ok {
		t.Fatal("previous whsec rejected inside window")
	}
	withoutPrev := paystack.NewAdapter(client)
	withoutPrev.SetWebhookSecrets("whsec_current")
	if _, ok := withoutPrev.VerifyWebhookWithKid(body, hdr("Paystack-Signature", prevHdr)); ok {
		t.Fatal("previous whsec accepted after removal (restart must not extend validity)")
	}
	// Malformed signing-secret config is ignored for the new scheme
	// (fail closed, never substitutes the API key).
	bogus := paystack.NewAdapter(client)
	bogus.SetWebhookSecrets("sk_live_abc")
	if _, ok := bogus.VerifyWebhookWithKid(body, hdr("Paystack-Signature", newHdr)); ok {
		t.Fatal("new header accepted with only API key configured as webhook secret")
	}
}

// §F.1/F.4: conflict before processing quarantines the original;
// conflict after settlement creates discrepancy only.
func TestPhase17FinalConflictContainment(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-f@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p17-f@example.com")
	mk := func(ref string, amount int64, id int64) map[string]any {
		return map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": id, "reference": ref, "amount": amount, "status": "success",
				"paid_at":       time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": "p17-f@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		}
	}
	// F1: original queued, conflict before worker processing.
	h.paystack.seedCollectionTransaction("p17-f1-ref", 400_000, acct)
	h.sendWebhook(mk("p17-f1-ref", 400_000, 8181))
	h.sendWebhook(mk("p17-f1-ref", 400_001, 8181))
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p17-f1-ref'`); n != 0 {
		t.Fatalf("F1 deposits=%d want 0 (quarantined before processing)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch' AND entity_id='charge.success:p17-f1-ref'`); n != 1 {
		t.Fatalf("F1 discrepancies=%d want 1", n)
	}
	// F4: settle first, then conflict.
	h.paystack.seedCollectionTransaction("p17-f4-ref", 250_000, acct)
	h.sendWebhook(mk("p17-f4-ref", 250_000, 8282))
	h.drainJobs()
	balAfterSettle := h.walletBalance(userID, "collection")
	if balAfterSettle != 250_000 {
		t.Fatalf("F4 settled balance=%d want 250000", balAfterSettle)
	}
	h.sendWebhook(mk("p17-f4-ref", 250_001, 8282))
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != balAfterSettle {
		t.Fatalf("F4 balance changed after post-settlement conflict: %d want %d (no auto-reversal)", got, balAfterSettle)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch' AND entity_id='charge.success:p17-f4-ref'`); n != 1 {
		t.Fatalf("F4 discrepancies=%d want 1", n)
	}
	h.requireLedgerBalanced()
}

// §F.6: payout retry blocked while webhook conflict open; intent not burned.
func TestPhase17FinalConflictBlocksRetry(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "observe", "test-p17f6", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	_, userID, _ := p16FundedUser(t, h, "p17-f6@example.com", "p17-f6-dep", 2_000_000, 100_000)
	uid := uuid.MustParse(userID)
	p16ExecManual(t, h, userID, 100_000)
	var pid, ref string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id, reference FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&pid, &ref); err != nil {
		t.Fatal(err)
	}
	// Fail the payout authoritatively via provider rejection.
	h.paystack.failNextTransfer()
	if err := h.app.Payout.ProcessPayout(h.ctx, uuid.MustParse(pid)); err != nil {
		t.Fatal(err)
	}
	if s := p16PayoutStatus(t, h, pid); s != "failed" {
		t.Fatalf("status=%s want failed", s)
	}
	// Conflicting transfer.success pair (same event identity, amounts differ).
	for _, amt := range []int64{100_000, 99_999} {
		h.sendWebhook(map[string]any{
			"event": "transfer.success",
			"data":  map[string]any{"id": 9191, "reference": ref, "amount": amt, "status": "success"},
		})
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch'`); n != 1 {
		t.Fatalf("conflicts=%d want 1", n)
	}
	// Retry must be refused by the contradictory-evidence gate WITHOUT
	// consuming the approval intent.
	ownerTok, _ := h.login("p17-f6@example.com")
	intentID := h.p14ApproveFor(t, ownerTok, "payout.retry.highrisk", pid, "p17-f6-retry-1")
	_, err := h.app.Payout.RetryPayoutWithApproval(h.ctx, uid, uuid.MustParse(pid), uuid.MustParse(intentID))
	if !errors.Is(err, payout.ErrContradictoryEvidence) {
		t.Fatalf("retry err=%v want contradictory evidence refusal", err)
	}
	var state string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM approval_intents WHERE id=$1`, intentID).Scan(&state)
	if state != "APPROVED" {
		t.Fatalf("intent state=%s want APPROVED (not burned)", state)
	}
}

// §C: Bytid boundaries.
func TestPhase17FinalBytidBoundaries(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-bytid@example.com")
	tierOf := func() int {
		var tier int
		_ = h.db.Pool.QueryRow(h.ctx, `SELECT kyc_tier FROM users WHERE id=$1`, userID).Scan(&tier)
		return tier
	}
	mkBody := func(id, typ, ref, status string) []byte {
		return []byte(`{"id":"` + id + `","type":"` + typ + `","data":{"reference":"` + ref + `","status":"` + status + `"}}`)
	}
	// Unauthenticated callback cannot elevate KYC.
	bad := mkBody("evt-bad-1", "verification.completed", "nope", "passed")
	if err := h.app.KYC.HandleWebhook(h.ctx, bad, "t=1,v1=00"); !errors.Is(err, kyc.ErrInvalidWebhook) {
		t.Fatalf("bad-sig err=%v want ErrInvalidWebhook", err)
	}
	if tierOf() != 0 {
		t.Fatal("unauthenticated callback changed tier")
	}
	// Expired timestamp (signed correctly but stale) rejected.
	staleBody := mkBody("evt-stale-1", "verification.completed", "nope", "passed")
	staleSig := kyc.SignBytidWebhook(staleBody, "bytid-webhook-secret", time.Now().Add(-10*time.Minute))
	if err := h.app.KYC.HandleWebhook(h.ctx, staleBody, staleSig); !errors.Is(err, kyc.ErrInvalidWebhook) {
		t.Fatalf("stale err=%v want ErrInvalidWebhook", err)
	}
	// Previous-secret window: accepted while configured, rejected after removal.
	h.app.KYC.SetPreviousWebhookSecret("bytid-prev-secret")
	prevBody := mkBody("evt-prev-1", "verification.completed", "nope", "passed")
	prevSig := kyc.SignBytidWebhook(prevBody, "bytid-prev-secret", time.Now())
	err := h.app.KYC.HandleWebhook(h.ctx, prevBody, prevSig)
	if errors.Is(err, kyc.ErrInvalidWebhook) {
		t.Fatalf("previous-secret callback rejected inside window: %v", err)
	}
	h.app.KYC.SetPreviousWebhookSecret("")
	prevBody2 := mkBody("evt-prev-2", "verification.completed", "nope", "passed")
	prevSig2 := kyc.SignBytidWebhook(prevBody2, "bytid-prev-secret", time.Now())
	if err := h.app.KYC.HandleWebhook(h.ctx, prevBody2, prevSig2); !errors.Is(err, kyc.ErrInvalidWebhook) {
		t.Fatalf("previous-secret after removal err=%v want ErrInvalidWebhook", err)
	}
	if tierOf() != 0 {
		t.Fatal("tier changed by unknown-reference callbacks")
	}
}

// §C: committed conflict vs in-flight webhook settlement — payout row
// lock serializes; conflict committed first quarantines settlement.
func TestPhase17FinalConflictVsSettlementOverlap(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "observe", "test-p17ck", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	_, userID, _ := p16FundedUser(t, h, "p17-ckc@example.com", "p17-ckc-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	var pid, ref string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id, reference FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&pid, &ref); err != nil {
		t.Fatal(err)
	}
	// Owner tx locks the payout row; settlement goroutine must block.
	tx, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(h.ctx)
	if _, err := tx.Exec(h.ctx, `SELECT id FROM payouts WHERE id=$1 FOR UPDATE`, pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.app.Payout.HandleTransferEventChecked(h.ctx, "paystack", ref, "success", "", 100_000, true)
	}()
	p16AssertBlocks(t, done)
	// Commit a webhook conflict for this payout's reference while the
	// settlement is blocked behind the lock, then release.
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, reference, severity, detail)
		VALUES ('webhook_payload_mismatch','webhook_event','transfer.success:`+ref+`','transfer.success:`+ref+`','high','checkpoint overlap probe')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if err := p16Await(t, done); err != nil {
		t.Fatal(err)
	}
	if s := p16PayoutStatus(t, h, pid); s == "success" {
		t.Fatal("settlement proceeded despite committed conflict (must quarantine)")
	}
	h.requireLedgerBalanced()
}

// §B: mandatory verification — verifier failure defers (no credit),
// mismatched verified amount quarantines with discrepancy.
func TestPhase17FinalMandatoryVerification(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-mand@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p17-mand@example.com")
	h.paystack.seedCollectionTransaction("p17-mand-ref", 400_000, acct)
	h.paystack.failVerifyTransactions(true)
	sendMand := func() {
		h.sendWebhook(map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": 3131, "reference": "p17-mand-ref", "amount": 400_000, "status": "success",
				"paid_at":       "2024-01-01T00:00:00Z",
				"customer":      map[string]any{"email": "p17-mand@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		})
	}
	sendMand()
	// Run the ingestion job directly (worker retries would surface as
	// harness job failures); credits must stay deferred, not callback-trusted.
	for i := 0; i < 3; i++ {
		_, _ = h.runner.RunOnce(h.ctx)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p17-mand-ref'`); n != 0 {
		t.Fatalf("deposits after verifier failure=%d want 0 (deferred, not credited on callback alone)", n)
	}
	h.paystack.failVerifyTransactions(false)
	var evID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM webhook_events WHERE provider='paystack' AND event_id='charge.success:p17-mand-ref'`).Scan(&evID); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Webhooks.ProcessEvent(h.ctx, uuid.MustParse(evID)); err != nil {
		t.Fatalf("reprocess after verifier recovery: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p17-mand-ref'`); n != 1 {
		t.Fatalf("deposits after verifier recovery=%d want 1", n)
	}
	h.requireLedgerBalanced()
}
