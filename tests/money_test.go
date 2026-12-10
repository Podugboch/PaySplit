package tests

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Podugboch/PaySplit/internal/ledger"
	"github.com/Podugboch/PaySplit/internal/payout"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (h *harness) walletBalance(userID, typ string) int64 {
	h.t.Helper()
	var balance int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT available_balance FROM wallets WHERE user_id = $1 AND type = $2`, userID, typ).Scan(&balance); err != nil {
		h.t.Fatalf("wallet balance: %v", err)
	}
	return balance
}

func TestSplitExecutionEndToEnd(t *testing.T) {
	h := newHarness(t)
	email := "split@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)

	h.createRule(token, map[string]any{"name": "Invest", "type": "percentage", "percentage_bps": 1000, "beneficiary_id": benID, "priority": 10})
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID, "priority": 20})
	h.createRule(token, map[string]any{"name": "Brother", "type": "fixed", "amount_kobo": 5_000_000, "beneficiary_id": benID, "priority": 30})
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 500, "priority": 40})

	// Preview first: 10% + ₦100k + ₦50k + 5% of ₦600k.
	preview := h.expect("POST", "/v1/splits/preview", map[string]any{"amount_kobo": 60_000_000}, token, http.StatusOK)
	pdata := preview["data"].(map[string]any)
	if pdata["total_allocated_kobo"].(float64) != 24_000_000 || pdata["remainder_kobo"].(float64) != 36_000_000 {
		t.Fatalf("unexpected preview: %v", pdata)
	}

	h.sendDeposit("salary_ref_1", 60_000_000, email)
	h.recordAndConfirmDeposit(userID, "salary_ref_1")
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM salary_deposits`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE status = 'completed'`); n != 1 {
		t.Fatalf("completed executions = %d", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 3 {
		t.Fatalf("successful payouts = %d", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_allocations`); n != 4 {
		t.Fatalf("allocations = %d", n)
	}
	if got := h.walletBalance(userID, "savings"); got != 3_000_000 {
		t.Fatalf("savings balance = %d", got)
	}
	if got := h.walletBalance(userID, "collection"); got != 36_000_000 {
		t.Fatalf("collection balance = %d", got)
	}
	h.requireLedgerBalanced()

	// Statement and receipt endpoints work for the owner.
	wallets := h.expect("GET", "/v1/wallets", nil, token, http.StatusOK)
	list := wallets["data"].([]any)
	if len(list) != 2 {
		t.Fatalf("wallets = %d", len(list))
	}
	var collectionID string
	for _, w := range list {
		wm := w.(map[string]any)
		if wm["type"] == "collection" {
			collectionID = wm["id"].(string)
		}
	}
	stmt := h.expect("GET", "/v1/wallets/"+collectionID+"/statement", nil, token, http.StatusOK)
	entries := stmt["data"].([]any)
	if len(entries) == 0 {
		t.Fatal("empty statement")
	}
	entryID := entries[0].(map[string]any)["entry_id"].(string)
	h.expect("GET", "/v1/wallets/"+collectionID+"/receipts/"+entryID, nil, token, http.StatusOK)

	// Money-sensitive resources are scoped by owner: another user sees 404.
	otherToken, _, _ := h.registerAndLogin("split-other@example.com")
	var executionID, payoutID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM split_executions LIMIT 1`).Scan(&executionID); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts LIMIT 1`).Scan(&payoutID); err != nil {
		t.Fatal(err)
	}
	h.expect("GET", "/v1/splits/executions/"+executionID, nil, otherToken, http.StatusNotFound)
	h.expect("GET", "/v1/payouts/"+payoutID, nil, otherToken, http.StatusNotFound)
	h.expect("GET", "/v1/wallets/"+collectionID, nil, otherToken, http.StatusNotFound)
}

func TestDuplicateSalaryWebhook(t *testing.T) {
	h := newHarness(t)
	email := "duplicate@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.sendDeposit("dup_ref_1", 10_000_000, email)
	h.sendDeposit("dup_ref_1", 10_000_000, email)
	h.recordAndConfirmDeposit(userID, "dup_ref_1")
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM salary_deposits`); n != 1 {
		t.Fatalf("deposits = %d", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 1 {
		t.Fatalf("executions = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection balance = %d", got)
	}
	h.requireLedgerBalanced()
}

func TestConcurrentDepositProcessing(t *testing.T) {
	h := newHarness(t)
	email := "concurrent@example.com"
	_, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.sendDeposit("concurrent_ref", 7_000_000, email)
	// Webhooks are processed asynchronously: run the webhook job so the deposit
	// row exists, then race four processors on it.
	if worked, err := h.runner.RunOnce(h.ctx); err != nil || !worked {
		t.Fatalf("webhook job: %v %v", worked, err)
	}
	h.confirmAwaitingDeposits(userID)
	depositID := h.depositID("concurrent_ref")
	id := uuid.MustParse(depositID)

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = h.app.Payout.ProcessSalaryDeposit(h.ctx, id)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 1 {
		t.Fatalf("executions = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 7_000_000 {
		t.Fatalf("collection balance = %d (double credit?)", got)
	}
	h.requireLedgerBalanced()
}

func TestPayoutFailureRecoveryAndRetry(t *testing.T) {
	h := newHarness(t)
	email := "recovery@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})

	h.paystack.failNextTransfer()
	h.sendDeposit("recovery_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "recovery_ref")
	h.drainJobs()

	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'failed'`); n != 1 {
		t.Fatalf("failed payouts = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection after failure = %d", got)
	}
	h.requireLedgerBalanced()
}

func TestPayoutRetryWithIdempotency(t *testing.T) {
	h := newHarness(t)
	email := "retry@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})

	h.paystack.failNextTransfer()
	h.sendDeposit("retry_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "retry_ref")
	h.drainJobs()

	var payoutID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts LIMIT 1`).Scan(&payoutID); err != nil {
		t.Fatal(err)
	}
	retryIntent := h.p14ApproveFor(t, token, "payout.retry.highrisk", payoutID, "money-retry-intent-1")
	headers := map[string]string{"Idempotency-Key": "retry-key-1"}
	status, resp, _ := h.do("POST", "/v1/payouts/"+payoutID+"/retry", map[string]any{"approval_intent_id": retryIntent}, token, headers)
	if status != http.StatusAccepted {
		t.Fatalf("retry status %d: %v", status, resp)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("successful payouts = %d", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection after retry = %d", got)
	}
	h.requireLedgerBalanced()
}

func TestConcurrentPayoutRetriesReserveOnce(t *testing.T) {
	h := newHarness(t)
	email := "retry-race@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})

	h.paystack.failNextTransfer()
	h.sendDeposit("retry_race_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, "retry_race_ref")
	h.drainJobs()

	var payoutID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts LIMIT 1`).Scan(&payoutID); err != nil {
		t.Fatal(err)
	}
	uid, _ := uuid.Parse(userID)
	pid, _ := uuid.Parse(payoutID)
	retryIntent := h.p14ApproveFor(t, token, "payout.retry.highrisk", payoutID, "money-conc-retry-1")
	_ = retryIntent

	var wg sync.WaitGroup
	results := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, results[i] = h.app.Payout.RetryPayoutWithApproval(h.ctx, uid, pid, mustUUID(t, retryIntent))
		}(i)
	}
	wg.Wait()

	successes, refusals := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, payout.ErrPayoutNotRetryable):
			refusals++
		default:
			t.Fatalf("unexpected retry error: %v", err)
		}
	}
	if successes != 1 || refusals != 1 {
		t.Fatalf("successes=%d refusals=%d (double reservation?)", successes, refusals)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection after concurrent retries = %d, want 10000000", got)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status = 'success'`); n != 1 {
		t.Fatalf("successful payouts = %d", n)
	}
	h.requireLedgerBalanced()
}

func TestUnverifiedUserCannotDisburse(t *testing.T) {
	h := newHarness(t)
	email := "unverified@example.com"
	token, _, userID := h.registerAndLogin(email)
	// KYC tier 0: beneficiary and rule can exist, but payout must be blocked.
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 5_000_000, "beneficiary_id": benID})
	h.sendDeposit("unverified_ref", 10_000_000, email)
	h.drainJobs()

	// Phase 10C.3: tier-0 deposit is held BEFORE splitting (stronger
	// than the old allocation gate): no payouts, no allocations at all.
	if n := h.count(`SELECT COUNT(*) FROM payouts`); n != 0 {
		t.Fatalf("payouts created for unverified user: %d", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions for unverified user held deposit = %d, want 0", n)
	}
	if cls := h.classificationOf(t, "unverified_ref"); cls != "awaiting_confirmation" {
		t.Fatalf("classification = %s, want awaiting_confirmation", cls)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection balance = %d", got)
	}
	h.requireLedgerBalanced()
}

func TestManualExecutionIdempotency(t *testing.T) {
	h := newHarness(t)
	email := "idempotent@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.sendDeposit("fund_ref", 50_000_000, email)
	h.drainJobs()
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "amount_kobo": 5_000_000})

	headers := map[string]string{"Idempotency-Key": "manual-key-1"}
	status, first, _ := h.do("POST", "/v1/splits/execute", map[string]any{"amount_kobo": 20_000_000}, token, headers)
	if status != http.StatusAccepted {
		t.Fatalf("execute status %d: %v", status, first)
	}
	status, second, hdr := h.do("POST", "/v1/splits/execute", map[string]any{"amount_kobo": 20_000_000}, token, headers)
	if status != http.StatusAccepted {
		t.Fatalf("replay status %d: %v", status, second)
	}
	if hdr.Get("Idempotency-Replayed") != "true" {
		t.Fatal("expected replayed response")
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE source = 'manual'`); n != 1 {
		t.Fatalf("manual executions = %d", n)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings = %d", got)
	}
	h.requireLedgerBalanced()
}

func TestSplitRuleValidation(t *testing.T) {
	h := newHarness(t)
	token, _, _ := h.registerAndLogin("rules@example.com")
	benID := h.createBeneficiary(token)

	h.createRule(token, map[string]any{"name": "P60", "type": "percentage", "percentage_bps": 6000, "beneficiary_id": benID})
	h.expect("POST", "/v1/split-rules", map[string]any{
		"name": "P50", "type": "percentage", "percentage_bps": 5000, "beneficiary_id": benID,
	}, token, http.StatusUnprocessableEntity)

	// Another user's beneficiary cannot be used.
	otherToken, _, _ := h.registerAndLogin("rules-other@example.com")
	otherBen := h.createBeneficiary(otherToken)
	h.expect("POST", "/v1/split-rules", map[string]any{
		"name": "Stolen", "type": "fixed", "amount_kobo": 1000, "beneficiary_id": otherBen,
	}, token, http.StatusUnprocessableEntity)
}

func TestLedgerInvariants(t *testing.T) {
	h := newHarness(t)
	svc := ledger.NewService()
	clearing, err := ledger.GetAccountByCode(h.ctx, h.db.Pool, ledger.AccountPaystackClearing)
	if err != nil {
		t.Fatal(err)
	}
	payable, err := ledger.GetAccountByCode(h.ctx, h.db.Pool, ledger.AccountPayoutPayable)
	if err != nil {
		t.Fatal(err)
	}
	clearingStart, payableStart := clearing.Balance, payable.Balance

	err = h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := svc.Post(h.ctx, tx, ledger.PostRequest{
			Reference: "unbalanced-1", Kind: "deposit", Description: "unbalanced",
			Postings: []ledger.Posting{
				{AccountID: clearing.ID, Direction: ledger.Debit, Amount: 100},
				{AccountID: payable.ID, Direction: ledger.Credit, Amount: 99},
			},
		})
		return err
	})
	if !errors.Is(err, ledger.ErrUnbalanced) {
		t.Fatalf("expected unbalanced error, got %v", err)
	}

	// Phase 18: postings must match an operation profile bound to a
	// durable deposit row; seed one (amount 100) for this user.
	_, _, balUserID := h.registerAndLogin("ledger-invariants@example.com")
	var depID, walletAcct uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
		VALUES ($1, 100, 'paystack', 'ledger-invariants-dep') RETURNING id`, balUserID).Scan(&depID); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT la.id FROM ledger_accounts la JOIN wallets w ON w.id = la.wallet_id
		WHERE w.user_id = $1 AND w.type = 'collection'`, balUserID).Scan(&walletAcct); err != nil {
		t.Fatal(err)
	}
	balRef := "deposit:" + depID.String()
	err = h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := svc.Post(h.ctx, tx, ledger.PostRequest{
			Reference: balRef, Kind: "deposit", Description: "balanced",
			Postings: []ledger.Posting{
				{AccountID: clearing.ID, Direction: ledger.Debit, Amount: 100},
				{AccountID: walletAcct, Direction: ledger.Credit, Amount: 100},
			},
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Posted entries are immutable, even for the database owner.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE ledger_entries SET amount_kobo = 1 WHERE transaction_id = (SELECT id FROM ledger_transactions WHERE reference = $1)`, balRef); err == nil {
		t.Fatal("expected immutability trigger to reject UPDATE")
	}

	// Reversals post the exact opposite entries and restore balances.
	err = h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := svc.Reverse(h.ctx, tx, balRef, "balanced-1-reversal", "audit test")
		return err
	})
	if err != nil {
		t.Fatalf("reverse: %v", err)
	}
	clearingAfter, _ := ledger.GetAccountByCode(h.ctx, h.db.Pool, ledger.AccountPaystackClearing)
	payableAfter, _ := ledger.GetAccountByCode(h.ctx, h.db.Pool, ledger.AccountPayoutPayable)
	if clearingAfter.Balance != clearingStart || payableAfter.Balance != payableStart {
		t.Fatalf("reversal did not restore pre-transaction balances: clearing %d->%d (want %d) payable %d->%d (want %d)",
			clearingStart, clearingAfter.Balance, clearingStart, payableStart, payableAfter.Balance, payableStart)
	}
	// The same transaction cannot be reversed twice.
	err = h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := svc.Reverse(h.ctx, tx, balRef, "balanced-1-reversal-2", "audit test")
		return err
	})
	if !errors.Is(err, ledger.ErrAlreadyReversed) {
		t.Fatalf("expected ErrAlreadyReversed, got %v", err)
	}
	h.requireLedgerBalanced()
}

func TestPaystackWebhookRejectsBadSignature(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", strings.NewReader(`{"event":"charge.success"}`))
	req.Header.Set("X-Paystack-Signature", "nope")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", res.StatusCode)
	}
}
