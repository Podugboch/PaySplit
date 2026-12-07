package tests

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Phase 10C.2 salary-identification engine tests (fake providers only).

func salaryQueryString(t *testing.T, h *harness, query string, args ...any) string {
	t.Helper()
	var s string
	if err := h.db.Pool.QueryRow(h.ctx, query, args...).Scan(&s); err != nil {
		t.Fatalf("query %s: %v", query, err)
	}
	return s
}

// seedSenderTx seeds the fake Paystack verified-transaction view WITH
// sender evidence (name/bank/account/narration) for enrichment.
func (h *harness) seedSenderTx(ref string, amount int64, receiver, senderName, senderBank, senderAcct, narration string) {
	h.t.Helper()
	h.paystack.mu.Lock()
	defer h.paystack.mu.Unlock()
	h.paystack.transactions[ref] = map[string]any{
		"id": 7, "reference": ref, "amount": amount, "status": "success", "currency": "NGN",
		"channel": "bank_transfer", "paid_at": time.Now().UTC().Format(time.RFC3339),
		"authorization": map[string]any{
			"channel":                      "dedicated_nuban",
			"card_type":                    "transfer",
			"receiver_bank_account_number": receiver,
			"receiver_bank":                "Test Bank",
			"sender_name":                  senderName,
			"sender_bank":                  senderBank,
			"sender_bank_account_number":   senderAcct,
			"narration":                    narration,
		},
		"customer": map[string]any{"email": "customer@example.com", "customer_code": "CUS_test"},
	}
}

// sendDepositWithSender delivers a signed dedicated-account webhook whose
// payload and verified record both carry the given sender evidence.
func (h *harness) sendDepositWithSender(ref string, amount int64, email, senderName, senderBank, senderAcct, narration string) {
	h.t.Helper()
	account := h.ensureCollectionAccount(email)
	h.seedSenderTx(ref, amount, account, senderName, senderBank, senderAcct, narration)
	payload := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": time.Now().UnixNano(), "reference": ref, "amount": amount,
			"status": "success", "paid_at": time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": email, "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": account, "sender_name": senderName, "sender_bank": senderBank, "sender_bank_account_number": senderAcct, "narration": narration},
		},
	}
	h.sendWebhook(payload)
}

func (h *harness) classificationOf(t *testing.T, ref string) string {
	t.Helper()
	return salaryQueryString(t, h, `SELECT classification_status FROM salary_deposits WHERE provider_reference=$1`, ref)
}

func (h *harness) reconcileOK(t *testing.T, userID string) {
	t.Helper()
	uid, err := uuid.Parse(userID)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := h.app.SalaryID.ReconcileProvenance(h.ctx, h.db.Pool, uid)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !rep.Balanced {
		t.Fatalf("provenance unbalanced: %+v drifts=%v", rep, rep.Drifts)
	}
}

// T1: friend transfer with misleading narration and NO payroll source:
// classification stays awaiting (engine), snapshot stored fingerprinted.
// Phase 10C.3: automatic distribution is gated on eligibility (V1).
func TestSalaryIdEngine_FriendHeldAsAwaiting(t *testing.T) {
	h := newHarness(t)
	email := "eng-friend@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID, "priority": 20})

	h.sendDepositWithSender("eng_friend_ref", 50_000_000, email, "Friend Person", "058", "0011223344", "Salary for June")
	h.drainJobs()

	if cls := h.classificationOf(t, "eng_friend_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("classification=%s, want awaiting_confirmation", cls)
	}
	// Snapshot: name stored, fingerprint present, last4 present, RAW
	// account number nowhere in the deposit row.
	row := salaryQueryString(t, h, `SELECT COALESCE(sender_name,'')||'|'||COALESCE(sender_fingerprint,'')||'|'||COALESCE(sender_account_last4,'')
		FROM salary_deposits WHERE provider_reference='eng_friend_ref'`)
	if row == "" || row[:5] != "Frien" {
		t.Fatalf("unexpected snapshot row: %q", row)
	}
	var fp string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT sender_fingerprint FROM salary_deposits WHERE provider_reference='eng_friend_ref'`).Scan(&fp)
	if fp == "" {
		t.Fatal("sender fingerprint empty")
	}
	var rawCount int
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT COUNT(*) FROM salary_deposits
		WHERE sender_name LIKE '%0011223344%' OR narration LIKE '%0011223344%'`).Scan(&rawCount)
	if rawCount != 0 {
		t.Fatal("raw sender account number persisted")
	}
	bal, err := h.app.SalaryID.GetBalances(h.ctx, h.db.Pool, uuid.MustParse(userID))
	if err != nil {
		t.Fatal(err)
	}
	if bal.UnconfirmedUnconsumed != 50_000_000 || bal.IdentifiedUnconsumed != 0 {
		t.Fatalf("provenance after friend credit: %+v, want unconfirmed 50M identified 0", bal)
	}
	h.reconcileOK(t, userID)
	// Phase 10C.3 gate: held deposits do NOT distribute.
	if got := h.walletBalance(userID, "savings"); got != 0 {
		t.Fatalf("savings after held friend deposit = %d, want 0 (V1 gate)", got)
	}
	if got := h.walletBalance(userID, "collection"); got != 50_000_000 {
		t.Fatalf("collection after held friend deposit = %d, want 50000000 (credited, held)", got)
	}
	_ = token
}

// T2: trusted source + Tier-A purpose in verified record -> eligible.
func TestSalaryIdEngine_TrustedSourceDoesNotAutoClassify(t *testing.T) {
	h := newHarness(t)
	email := "eng-trusted@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)

	resp := h.expect("POST", "/v1/payroll-sources", map[string]any{
		"provider": "paystack", "sender_account_number": "0011223344", "sender_bank": "058",
		"display_name": "Employer payroll", "narration_pattern": "salary",
	}, token, http.StatusCreated)
	srcID := resp["data"].(map[string]any)["id"].(string)
	if strings.Contains(mustJSON(t, resp), "0011223344") {
		t.Fatal("raw sender account number echoed in API response")
	}

	h.sendDepositWithSender("eng_salary_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.drainJobs()

	// Tier-A audit (10C.3): trusted sender + matching narration is NOT
	// authenticated payroll-purpose evidence. Still awaiting.
	if cls := h.classificationOf(t, "eng_salary_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("classification=%s, want awaiting_confirmation (no auto-classify)", cls)
	}
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='eng_salary_ref'`)
	h.expect("POST", "/v1/salary-deposits/"+depID+"/confirm-salary", map[string]any{}, token, http.StatusOK)
	if cls := h.classificationOf(t, "eng_salary_ref"); cls != "salary_eligible" {
		t.Fatalf("after owner confirm classification=%s, want salary_eligible", cls)
	}
	gotSrc := salaryQueryString(t, h, `SELECT COALESCE(payroll_source_id::text,'') FROM salary_deposits WHERE provider_reference='eng_salary_ref'`)
	if gotSrc != "" {
		t.Fatalf("payroll_source_id=%s, want empty (confirm without source creation)", gotSrc)
	}
	_ = srcID
	bal, _ := h.app.SalaryID.GetBalances(h.ctx, h.db.Pool, uuid.MustParse(userID))
	if bal.IdentifiedUnconsumed != 50_000_000 || bal.UnconfirmedUnconsumed != 0 {
		t.Fatalf("provenance: %+v", bal)
	}
	h.reconcileOK(t, userID)
}

// T3: owner confirmation (Route B) creates rule; next deposit auto-classifies.
func TestSalaryIdEngine_OwnerConfirmCreatesRule(t *testing.T) {
	h := newHarness(t)
	email := "eng-confirm@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)

	h.sendDepositWithSender("eng_confirm_1", 50_000_000, email, "ACME LTD", "058", "0099887766", "Salary for June")
	// Run jobs only until the deposit is recorded + classified (awaiting),
	// BEFORE legacy distribution would create its execution.
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='eng_confirm_1'`) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("runonce: %v", err)
		}
	}
	if cls := h.classificationOf(t, "eng_confirm_1"); cls != "awaiting_confirmation" {
		t.Fatalf("pre-confirm classification=%s, want awaiting_confirmation", cls)
	}
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='eng_confirm_1'`)
	conf := h.expect("POST", "/v1/salary-deposits/"+depID+"/confirm-salary", map[string]any{
		"create_payroll_source": true, "display_name": "Employer payroll", "narration_pattern": "salary",
	}, token, http.StatusOK)
	if conf["data"].(map[string]any)["classification_status"] != "salary_eligible" {
		t.Fatalf("confirm response: %v", conf)
	}
	if n := h.count(`SELECT COUNT(*) FROM payroll_sources WHERE user_id=$1 AND is_active`, userID); n != 1 {
		t.Fatalf("payroll sources=%d, want 1", n)
	}
	h.drainJobs()
	// Second salary from same sender: the created rule does NOT
	// auto-classify (Tier-A audit) — deposit-specific confirmation required.
	h.sendDepositWithSender("eng_confirm_2", 50_000_000, email, "ACME LTD", "058", "0099887766", "Salary for July")
	h.drainJobs()
	if cls := h.classificationOf(t, "eng_confirm_2"); cls != "awaiting_confirmation" {
		t.Fatalf("second deposit classification=%s, want awaiting_confirmation", cls)
	}
	dep2 := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='eng_confirm_2'`)
	h.expect("POST", "/v1/salary-deposits/"+dep2+"/confirm-salary", map[string]any{}, token, http.StatusOK)
	h.drainJobs()
	if cls := h.classificationOf(t, "eng_confirm_2"); cls != "salary_eligible" {
		t.Fatalf("second deposit after confirm classification=%s, want salary_eligible", cls)
	}
	bal, _ := h.app.SalaryID.GetBalances(h.ctx, h.db.Pool, uuid.MustParse(userID))
	if bal.IdentifiedUnconsumed != 100_000_000 {
		t.Fatalf("identified=%d, want 100000000 (two deposits)", bal.IdentifiedUnconsumed)
	}
	h.reconcileOK(t, userID)
}

// T4: trusted sender but non-salary purpose narration -> held; owner can
// then confirm non-salary. Missing evidence -> held.
func TestSalaryIdEngine_ReimbursementAndMissingEvidenceHeld(t *testing.T) {
	h := newHarness(t)
	email := "eng-reimb@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.expect("POST", "/v1/payroll-sources", map[string]any{
		"provider": "paystack", "sender_account_number": "0011223344", "sender_bank": "058",
		"display_name": "Employer payroll", "narration_pattern": "salary",
	}, token, http.StatusCreated)

	h.sendDepositWithSender("eng_reimb_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Reimbursement for travel")
	h.drainJobs()
	if cls := h.classificationOf(t, "eng_reimb_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("reimbursement classification=%s, want awaiting_confirmation", cls)
	}
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='eng_reimb_ref'`)
	h.expect("POST", "/v1/salary-deposits/"+depID+"/confirm-non-salary", map[string]any{}, token, http.StatusOK)
	if cls := h.classificationOf(t, "eng_reimb_ref"); cls != "non_salary_confirmed" {
		t.Fatalf("after non-salary confirm classification=%s", cls)
	}

	// Missing sender evidence entirely (standard harness deposit).
	h.sendDeposit("eng_noevidence_ref", 5_000_000, email)
	h.drainJobs()
	if cls := h.classificationOf(t, "eng_noevidence_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("no-evidence classification=%s, want awaiting_confirmation", cls)
	}
	h.reconcileOK(t, userID)
}

// T5: unauthorized + tier-gated confirmation; concurrent confirmation.
func TestSalaryIdEngine_ConfirmationGuards(t *testing.T) {
	h := newHarness(t)
	email := "eng-guard@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	otherToken, _, _ := h.registerAndLogin("eng-guard-other@example.com")

	h.sendDepositWithSender("eng_guard_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	// Confirm BEFORE legacy distribution runs the deposit (10C.2 sequencing):
	// run jobs only until the deposit is recorded.
	for i := 0; i < 20; i++ {
		if h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='eng_guard_ref'`) == 1 {
			break
		}
		if _, err := h.runner.RunOnce(h.ctx); err != nil {
			t.Fatalf("runonce: %v", err)
		}
	}
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='eng_guard_ref'`)

	// Another user: 404 (existence not leaked).
	status, _, _ := h.do("POST", "/v1/salary-deposits/"+depID+"/confirm-salary", map[string]any{}, otherToken, nil)
	if status != http.StatusNotFound {
		t.Fatalf("foreign confirm status=%d, want 404", status)
	}
	// Concurrent owner confirmations: all succeed, allocated exactly once.
	client := &http.Client{Timeout: 10 * time.Second}
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, _ := json.Marshal(map[string]any{})
			req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost,
				h.server.URL+"/v1/salary-deposits/"+depID+"/confirm-salary", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			mu.Lock()
			if resp.StatusCode == http.StatusOK {
				okCount++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if okCount != 8 {
		t.Fatalf("concurrent confirms ok=%d, want 8", okCount)
	}
	bal, _ := h.app.SalaryID.GetBalances(h.ctx, h.db.Pool, uuid.MustParse(userID))
	if bal.IdentifiedUnconsumed != 50_000_000 {
		t.Fatalf("identified=%d, want exactly 50000000 after concurrent confirms", bal.IdentifiedUnconsumed)
	}
	h.reconcileOK(t, userID)

	// Tier < 2 cannot confirm.
	email2 := "eng-tier1@example.com"
	token2, _, user2 := h.registerAndLogin(email2)
	h.setTier(user2, 1)
	h.sendDepositWithSender("eng_tier_ref", 5_000_000, email2, "ACME LTD", "058", "0011223344", "Salary for June")
	h.drainJobs()
	dep2 := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='eng_tier_ref'`)
	status, _, _ = h.do("POST", "/v1/salary-deposits/"+dep2+"/confirm-salary", map[string]any{}, token2, nil)
	if status != http.StatusForbidden {
		t.Fatalf("tier1 confirm status=%d, want 403", status)
	}
}

// T6: historical guards — already-distributed deposit cannot be confirmed;
// unattributable historical balance (no provenance credit) cannot allocate.
func TestSalaryIdEngine_HistoricalGuards(t *testing.T) {
	h := newHarness(t)
	email := "eng-hist@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})

	// Deposit distributed by legacy rules in a pre-10C.3 world is simulated
	// by an execution row: confirmation must refuse (already distributed).
	h.sendDepositWithSender("eng_hist_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.drainJobs()
	depID := salaryQueryString(t, h, `SELECT id::text FROM salary_deposits WHERE provider_reference='eng_hist_ref'`)
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO split_executions
		(user_id, salary_deposit_id, reference, source, incoming_amount_kobo, total_allocated_kobo, remainder_kobo, status)
		VALUES ($1,$2,'split:hist','webhook',50000000,15000000,35000000,'completed')`, userID, depID); err != nil {
		t.Fatalf("seed historical execution: %v", err)
	}
	status, _, _ := h.do("POST", "/v1/salary-deposits/"+depID+"/confirm-salary", map[string]any{}, token, nil)
	if status != http.StatusConflict {
		t.Fatalf("confirm already-distributed status=%d, want 409", status)
	}

	// Unattributable historical deposit: direct insert, no provenance credit.
	var histID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO salary_deposits
		(user_id, amount_kobo, provider, provider_reference, status)
		VALUES ($1,10000000,'paystack','eng_hist_raw','processed') RETURNING id`, userID).Scan(&histID); err != nil {
		t.Fatalf("seed historical deposit: %v", err)
	}
	status, _, _ = h.do("POST", "/v1/salary-deposits/"+histID+"/confirm-salary", map[string]any{}, token, nil)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("confirm unattributable historical status=%d, want 422", status)
	}
	h.reconcileOK(t, userID)
}

// T7: duplicate webhook delivery credits provenance exactly once.
func TestSalaryIdEngine_DuplicateDeliveryOnce(t *testing.T) {
	h := newHarness(t)
	email := "eng-dup@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.sendDepositWithSender("eng_dup_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.drainJobs()
	h.sendDepositWithSender("eng_dup_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='eng_dup_ref'`); n != 1 {
		t.Fatalf("deposits=%d, want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM provenance_entries WHERE kind='credit_unconfirmed'`); n != 1 {
		t.Fatalf("provenance credits=%d, want 1", n)
	}
	bal, _ := h.app.SalaryID.GetBalances(h.ctx, h.db.Pool, uuid.MustParse(userID))
	if bal.UnconfirmedUnconsumed+bal.IdentifiedUnconsumed != 50_000_000 {
		t.Fatalf("provenance total=%d, want 50000000", bal.UnconfirmedUnconsumed+bal.IdentifiedUnconsumed)
	}
	h.reconcileOK(t, userID)
}
