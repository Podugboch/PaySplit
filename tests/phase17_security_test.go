package tests

// Phase 17 provider/webhook hardening tests (synthetic only).

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/kyc"
	"github.com/Podugboch/PaySplit/internal/payment/monnify"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
)

func p17SignNew(t *testing.T, secret string, ts int64, body []byte) string {
	t.Helper()
	mac := hmac.New(sha512.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(body)
	return fmt.Sprintf("t=%d,v1=whk_test1:%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestPhase17PaystackDualScheme(t *testing.T) {
	body := []byte(`{"event":"charge.success","data":{"reference":"r1"}}`)
	legacy := paystack.SignWebhook(body, "sk_live_abc")
	now := time.Now().Unix()
	newHdr := p17SignNew(t, "whsec_current", now, body)

	client := paystack.NewClient("https://api.paystack.co", "sk_live_abc", nil)
	a := paystack.NewAdapter(client)
	a.SetWebhookSecrets("whsec_current", "whsec_previous")

	hdr := func(pairs ...string) http.Header {
		h := http.Header{}
		for i := 0; i+1 < len(pairs); i += 2 {
			h.Set(pairs[i], pairs[i+1])
		}
		return h
	}
	// New scheme valid.
	kid, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", newHdr))
	if !ok || kid != "whk_test1" {
		t.Fatalf("new scheme kid=%q ok=%v", kid, ok)
	}
	// Legacy valid when new absent.
	kid, ok = a.VerifyWebhookWithKid(body, hdr("X-Paystack-Signature", legacy))
	if !ok || kid != "legacy" {
		t.Fatalf("legacy kid=%q ok=%v", kid, ok)
	}
	// Tampered body fails both.
	if _, ok := a.VerifyWebhookWithKid(append(append([]byte{}, body...), ' '), hdr("Paystack-Signature", newHdr)); ok {
		t.Fatal("tampered body accepted (new)")
	}
	// Stale/future timestamps rejected.
	stale := p17SignNew(t, "whsec_current", now-301, body)
	if _, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", stale)); ok {
		t.Fatal("stale timestamp accepted")
	}
	future := p17SignNew(t, "whsec_current", now+301, body)
	if _, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", future)); ok {
		t.Fatal("future timestamp accepted")
	}
	// Previous secret accepted during rotation overlap.
	prev := p17SignNew(t, "whsec_previous", now, body)
	if _, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", prev)); !ok {
		t.Fatal("previous whsec rejected")
	}
	// Dual v1: wrong + right.
	mac := hmac.New(sha512.New, []byte("whsec_wrong"))
	mac.Write([]byte(fmt.Sprintf("%d.", now)))
	mac.Write(body)
	dual := fmt.Sprintf("t=%d,v1=whk_bad:%s,v1=whk_test1:%s", now,
		hex.EncodeToString(mac.Sum(nil)), strings.TrimPrefix(newHdr, fmt.Sprintf("t=%d,v1=whk_test1:", now)))
	if _, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", dual)); !ok {
		t.Fatal("dual v1 with one valid rejected")
	}
	// Present-but-invalid new header: NO downgrade to valid legacy.
	badNew := p17SignNew(t, "whsec_wrong", now, body)
	if _, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", badNew, "X-Paystack-Signature", legacy)); ok {
		t.Fatal("downgrade accepted: invalid new header + valid legacy")
	}
	// New header present but no whsec configured: fail closed.
	a2 := paystack.NewAdapter(client)
	if _, ok := a2.VerifyWebhookWithKid(body, hdr("Paystack-Signature", newHdr)); ok {
		t.Fatal("new header accepted without configured whsec")
	}
	// Malformed: duplicate t, garbage, duplicate headers.
	if _, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", newHdr+",t="+fmt.Sprint(now))); ok {
		t.Fatal("duplicate t accepted")
	}
	if _, ok := a.VerifyWebhookWithKid(body, hdr("Paystack-Signature", "garbage")); ok {
		t.Fatal("garbage header accepted")
	}
	dup := http.Header{}
	dup.Add("Paystack-Signature", newHdr)
	dup.Add("Paystack-Signature", newHdr)
	if _, ok := a.VerifyWebhookWithKid(body, dup); ok {
		t.Fatal("duplicate signature headers accepted")
	}
	// Malformed legacy encoding.
	if _, ok := a.VerifyWebhookWithKid(body, hdr("X-Paystack-Signature", "xyz")); ok {
		t.Fatal("malformed legacy accepted")
	}
}

func TestPhase17MonnifyOfficialVector(t *testing.T) {
	// Official Monnify sample (docs "Computing Request Validation Hash"):
	// secret + compact body -> published hash. Prose formula in docs
	// (SHA512(secret+body)) contradicts the vector; HMAC-SHA512 matches.
	secret := "91MUDL9N6U3BQRXBQ2PJ9M0PW4J22M1Y"
	body := []byte(`{"eventData":{"product":{"reference":"111222333","type":"OFFLINE_PAYMENT_AGENT"},"transactionReference":"MNFY|76|20211117154810|000001","paymentReference":"0.01462001097368737","paidOn":"17/11/2021 3:48:10 PM","paymentDescription":"Mockaroo Jesse","metaData":{},"destinationAccountInformation":{},"paymentSourceInformation":{},"amountPaid":78000,"totalPayable":78000,"offlineProductInformation":{"code":"41470","type":"DYNAMIC"},"cardDetails":{},"paymentMethod":"CASH","currency":"NGN","settlementAmount":77600,"paymentStatus":"PAID","customer":{"name":"Mockaroo Jesse","email":"111222333@ZZAMZ4WT4Y3E.monnify"}},"eventType":"SUCCESSFUL_TRANSACTION"}`)
	want := "f04fb635e04d71648bd3cc7999003da6861483342c856d05ddfa9b2dafacb873b0de1d0f8f67405d0010b4348b721c49fa171d317972618debba6b638aedcd3c"
	if !monnify.VerifySignature(body, want, secret) {
		t.Fatal("official Monnify test vector rejected by HMAC implementation")
	}
	if monnify.VerifySignature(append(append([]byte{}, body...), ' '), want, secret) {
		t.Fatal("tampered body accepted (Monnify)")
	}
	// Previous-secret window + shape checks via adapter.
	c := monnify.NewClient(monnify.Config{APIKey: "k", SecretKey: "curr-secret", SecretKeyPrevious: "prev-secret", ContractCode: "C"})
	ad := monnify.NewAdapter(c)
	prevSig := monnify.SignWebhook(body, "prev-secret")
	if !ad.VerifyWebhook(body, http.Header{"Monnify-Signature": []string{prevSig}}) {
		t.Fatal("previous Monnify secret rejected")
	}
	if ad.VerifyWebhook(body, http.Header{"Monnify-Signature": []string{"nothex"}}) {
		t.Fatal("malformed Monnify signature accepted")
	}
	dup := http.Header{}
	dup.Add("Monnify-Signature", prevSig)
	dup.Add("Monnify-Signature", prevSig)
	if ad.VerifyWebhook(body, dup) {
		t.Fatal("duplicate Monnify signature headers accepted")
	}
	// Unsigned: production client always rejects; sandbox-configured accepts.
	if ad.VerifyWebhook(body, http.Header{}) {
		t.Fatal("unsigned accepted by default client")
	}
	c2 := monnify.NewClient(monnify.Config{APIKey: "k", SecretKey: "s", ContractCode: "C", AllowUnsignedSandboxWebhooks: true, Production: false})
	if !monnify.NewAdapter(c2).VerifyWebhook(body, http.Header{}) {
		t.Fatal("explicit sandbox unsigned rejected (expected accepted in sandbox mode)")
	}
	c3 := monnify.NewClient(monnify.Config{APIKey: "k", SecretKey: "s", ContractCode: "C", AllowUnsignedSandboxWebhooks: true, Production: true})
	if monnify.NewAdapter(c3).VerifyWebhook(body, http.Header{}) {
		t.Fatal("unsigned accepted in production mode")
	}
}

// §10/§11: exact duplicate = one effect; same-ID different payload =
// discrepancy, original preserved, no second effect. (Paystack HTTP)
func TestPhase17WebhookConflicts(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-conf@example.com")
	h.setTier(userID, 2)
	h.ensureCollectionAccount("p17-conf@example.com")
	payload := func(ref string, amount int64) map[string]any {
		return map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": 4242, "reference": ref, "amount": amount, "status": "success",
				"paid_at":       time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": "p17-conf@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": h.ensureCollectionAccount("p17-conf@example.com")},
			},
		}
	}
	h.paystack.seedCollectionTransaction("p17-dup-ref", 500_000, h.ensureCollectionAccount("p17-conf@example.com"))
	h.sendWebhook(payload("p17-dup-ref", 500_000))
	h.sendWebhook(payload("p17-dup-ref", 500_000)) // exact duplicate
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p17-dup-ref'`); n != 1 {
		t.Fatalf("duplicate deposits=%d want 1", n)
	}
	// Same event identity (charge.success:p17-dup-ref), different amount.
	h.sendWebhook(payload("p17-dup-ref", 999_999))
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p17-dup-ref'`); n != 1 {
		t.Fatalf("conflicting deposits=%d want 1 (original preserved)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch' AND entity_id='charge.success:p17-dup-ref'`); n != 1 {
		t.Fatalf("conflict discrepancies=%d want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM webhook_events WHERE provider='paystack' AND conflict_detected_at IS NOT NULL`); n != 1 {
		t.Fatalf("conflict-flagged events=%d want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM audit_events WHERE action='webhook.conflict_detected'`); n != 1 {
		t.Fatalf("conflict audits=%d want 1", n)
	}
	h.requireLedgerBalanced()
}

// §15: transfer webhook amount mismatch never settles.
func TestPhase17TransferAmountMismatch(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "observe", "test-p17-amt", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	_, userID, _ := p16FundedUser(t, h, "p17-amt@example.com", "p17-amt-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	var pid, ref string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id, reference FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&pid, &ref); err != nil {
		t.Fatal(err)
	}
	// Production-realistic submitted attempt (webhooks can only arrive
	// after attempt persistence; Phase 18 settle profile requires it).
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO payment_intents (user_id, payout_id, amount_kobo, state, provider, provider_reference)
		SELECT user_id, id, amount_kobo, 'submitted', 'paystack', $2 FROM payouts WHERE id=$1
		ON CONFLICT (payout_id) DO UPDATE SET state='submitted', provider='paystack'`, pid, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `WITH ins AS (
		INSERT INTO payment_attempts (intent_id, attempt_no, provider, provider_reference, state)
		SELECT id, 1, 'paystack', $2, 'submitted' FROM payment_intents WHERE payout_id=$1
		ON CONFLICT (intent_id, attempt_no) DO NOTHING RETURNING id)
		UPDATE payment_intents i SET state='submitted', current_attempt_id = COALESCE((SELECT id FROM ins), i.current_attempt_id), provider='paystack'
		WHERE i.payout_id=$1`, pid, ref); err != nil {
		t.Fatal(err)
	}
	// Drive the checked handler directly (the webhook service's exact
	// entry point): a mismatched amount must not settle, a matching
	// amount must. (Job-order races with the payout worker are covered
	// by the existing submission tests.)
	if err := h.app.Payout.HandleTransferEventChecked(h.ctx, "paystack", ref, "success", "", 999, true); err != nil {
		t.Fatal(err)
	}
	if s := p16PayoutStatus(t, h, pid); s == "success" {
		t.Fatal("amount-mismatched transfer event settled the payout")
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='transfer_amount_mismatch' AND entity_id=$1`, pid); n != 1 {
		t.Fatalf("amount mismatch discrepancies=%d want 1", n)
	}
	if err := h.app.Payout.HandleTransferEventChecked(h.ctx, "paystack", ref, "success", "", 100_000, true); err != nil {
		t.Fatal(err)
	}
	h.drainJobs()
	if s := p16PayoutStatus(t, h, pid); s != "success" {
		t.Fatalf("correct-amount status=%s want success", s)
	}
	h.requireLedgerBalanced()
}

// §24: audit failure rolls back webhook ingestion (no trusted event).
func TestPhase17WebhookAuditFailureRollback(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-audit@example.com")
	h.setTier(userID, 2)
	h.ensureCollectionAccount("p17-audit@example.com")
	if _, err := h.db.Pool.Exec(h.ctx, `DELETE FROM audit_chain_head`); err != nil {
		t.Fatal(err)
	}
	h.paystack.seedCollectionTransaction("p17-audit-ref", 500_000, h.ensureCollectionAccount("p17-audit@example.com"))
	payload := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 5151, "reference": "p17-audit-ref", "amount": 500_000, "status": "success",
			"paid_at":       time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": "p17-audit@example.com", "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": h.ensureCollectionAccount("p17-audit@example.com")},
		},
	}
	raw := []byte(mustJSON(t, payload))
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, h.cfg.PaystackWebhookSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("webhook acked despite broken audit chain")
	}
	if n := h.count(`SELECT COUNT(*) FROM webhook_events WHERE provider='paystack' AND event_id LIKE '%p17-audit-ref%'`); n != 0 {
		t.Fatalf("webhook events persisted despite audit failure=%d want 0 (rollback)", n)
	}
	_, _ = h.db.Pool.Exec(h.ctx, `INSERT INTO audit_chain_head (id, last_seq, last_hash) VALUES (true,0,'GENESIS') ON CONFLICT (id) DO NOTHING`)
	_ = userID
}

// §22: concurrent duplicate ingestion produces exactly one effect.
func TestPhase17ConcurrentDuplicateWebhook(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-conc@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p17-conc@example.com")
	h.paystack.seedCollectionTransaction("p17-conc-ref", 700_000, acct)
	payload := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 6161, "reference": "p17-conc-ref", "amount": 700_000, "status": "success",
			"paid_at":       time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": "p17-conc@example.com", "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
		},
	}
	raw := []byte(mustJSON(t, payload))
	sig := paystack.SignWebhook(raw, h.cfg.PaystackWebhookSecret)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", strings.NewReader(string(raw)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Paystack-Signature", sig)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	close(start)
	wg.Wait()
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p17-conc-ref'`); n != 1 {
		t.Fatalf("concurrent deposits=%d want exactly 1", n)
	}
	h.requireLedgerBalanced()
	_ = uuid.Nil
}

// §12 Bytid: same event ID, different payload => discrepancy, acked,
// original processing outcome preserved.
func TestPhase17BytidWebhookConflict(t *testing.T) {
	h := newHarness(t)
	body1 := []byte(`{"id":"evt-p17-1","type":"verification.completed","data":{"reference":"unknown-ref-1","status":"passed"}}`)
	body2 := []byte(`{"id":"evt-p17-1","type":"verification.completed","data":{"reference":"unknown-ref-1","status":"failed"}}`)
	_ = h.app.KYC.HandleWebhook(h.ctx, body1, kycSign(t, body1)) // may error (unknown ref) but event is recorded
	err := h.app.KYC.HandleWebhook(h.ctx, body2, kycSign(t, body2))
	if err != nil {
		t.Fatalf("conflicting redelivery err=%v want nil (ack with discrepancy)", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch' AND entity_id='evt-p17-1'`); n != 1 {
		t.Fatalf("bytid conflict discrepancies=%d want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM webhook_events WHERE provider='bytid' AND event_id='evt-p17-1' AND conflict_detected_at IS NOT NULL`); n != 1 {
		t.Fatalf("bytid conflict-flagged=%d want 1", n)
	}
}

func kycSign(t *testing.T, body []byte) string {
	t.Helper()
	return kyc.SignBytidWebhook(body, "bytid-webhook-secret", time.Now())
}

// §25: genuine 00028 -> 00029 upgrade preserving webhook history;
// historical rows keep empty kid (never retro-claimed).
func TestPhase17MigrationStaged(t *testing.T) {
	root := t.TempDir()
	port := freeTCPPort(t)
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).Database("postgres").Username("postgres").Password("postgres").
		RuntimePath(filepath.Join(root, "runtime")).DataPath(filepath.Join(root, "data")).
		CachePath(pgCachePathForVersion(filepath.Join(root, "cache"))).Logger(nil)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Stop() }()
	ctx := context.Background()
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
	if err := database.Migrate(ctx, dsn, subsetFS(t, 28)); err != nil {
		t.Fatalf("migrate to 28: %v", err)
	}
	pool, err := database.Open(ctx, dsn, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var evID uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO webhook_events (provider, event_id, event_type, payload_sha256, payload, status)
		VALUES ('paystack','evt-hist','charge.success','abc123','{}'::jsonb,'processed') RETURNING id`).Scan(&evID); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to 29: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate 29: %v", err)
	}
	// Phase 18 adds migration 00030; the staged 00028->current upgrade
	// assertion now expects the latest version (history preservation
	// assertions below are unchanged).
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("version=%d err=%v want 31", v, err)
	}
	var kid string
	var conflictAt *time.Time
	if err := pool.Pool.QueryRow(ctx, `SELECT signature_kid, conflict_detected_at FROM webhook_events WHERE id=$1`, evID).Scan(&kid, &conflictAt); err != nil {
		t.Fatal(err)
	}
	if kid != "" || conflictAt != nil {
		t.Fatalf("historical row kid=%q conflict=%v want empty/nil (no retro-claim)", kid, conflictAt)
	}
}

// §22: concurrent conflicting ingestion — exactly one payload wins,
// the other is a recorded conflict, never a second effect.
func TestPhase17ConcurrentConflictingWebhook(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-confx@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p17-confx@example.com")
	h.paystack.seedCollectionTransaction("p17-confx-ref", 300_000, acct)
	mk := func(amount int64) []byte {
		return []byte(mustJSON(t, map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": 7171, "reference": "p17-confx-ref", "amount": amount, "status": "success",
				"paid_at":       time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": "p17-confx@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		}))
	}
	rawA, rawB := mk(300_000), mk(300_001)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, raw := range [][]byte{rawA, rawB} {
		wg.Add(1)
		go func(raw []byte) {
			defer wg.Done()
			<-start
			req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", strings.NewReader(string(raw)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, h.cfg.PaystackWebhookSecret))
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}(raw)
	}
	close(start)
	wg.Wait()
	h.drainJobs()
	// §F containment: with a conflict recorded before processing, the
	// original event is quarantined too — neither payload is credited;
	// resolution belongs to reconciliation on independent evidence.
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p17-confx-ref'`); n != 0 {
		t.Fatalf("conflicting concurrent deposits=%d want 0 (quarantined)", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch'`); n != 1 {
		t.Fatalf("conflict discrepancies=%d want 1", n)
	}
	h.requireLedgerBalanced()
}
