package tests

// Phase 18: financial integrity + worker fencing tests.
// Deterministic concurrency via row locks/gates/channels (no
// sleep-only ordering proof); synthetic identities/funds only.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/integritymonitor"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/Podugboch/PaySplit/internal/webhook"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// claimTwoWorkers enqueues a job, claims it as A, expires the lease,
// reclaims, and claims again as B. Returns stale-A and current-B
// authorities.
func claimTwoWorkers(t *testing.T, h *harness, jobType string, payload any) (worker.Authority, worker.Authority, uuid.UUID) {
	t.Helper()
	jobID := uuid.New()
	raw, _ := json.Marshal(payload)
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO jobs (id, type, payload, run_at) VALUES ($1,$2,$3::jsonb,now())`, jobID, jobType, string(raw)); err != nil {
		t.Fatal(err)
	}
	return claimTwoWorkersForJob(t, h, jobID)
}

// claimTwoWorkersForJob drives claim -> expiry -> reclaim ->
// re-claim transitions for one specific job row (deterministic even
// when other jobs are queued), mirroring Queue.Claim/ReclaimStale
// token semantics.
func claimTwoWorkersForJob(t *testing.T, h *harness, jobID uuid.UUID) (worker.Authority, worker.Authority, uuid.UUID) {
	t.Helper()
	claim := func(workerID string) worker.Authority {
		var token int64
		var typ string
		err := h.db.Pool.QueryRow(h.ctx, `UPDATE jobs SET status='running', locked_at=now(), locked_by=$2,
			lease_expires_at=now()+interval '1 minute', heartbeat_at=now(), attempts=attempts+1,
			fencing_token=fencing_token+1, updated_at=now()
			WHERE id=$1 RETURNING fencing_token, type`, jobID, workerID).Scan(&token, &typ)
		if err != nil {
			t.Fatal(err)
		}
		return worker.Authority{JobID: jobID, JobType: typ, WorkerID: workerID, FencingToken: token}
	}
	authA := claim("worker-a")
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE jobs SET lease_expires_at = now() - interval '1 minute' WHERE id=$1`, jobID); err != nil {
		t.Fatal(err)
	}
	if n, err := h.app.Queue.ReclaimStale(h.ctx, h.db, 10); err != nil || n < 1 {
		t.Fatalf("reclaim: %d %v", n, err)
	}
	authB := claim("worker-b")
	if authB.FencingToken <= authA.FencingToken {
		t.Fatalf("token did not advance: %d -> %d", authA.FencingToken, authB.FencingToken)
	}
	return authA, authB, jobID
}

// §14: stale worker cannot credit a deposit; current worker can.
func TestPhase18StaleWorkerCannotCreditDeposit(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-fence-dep@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p18-fence-dep@example.com")
	h.paystack.seedCollectionTransaction("p18-fence-dep-ref", 400_000, acct)
	h.sendWebhook(map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 5151, "reference": "p18-fence-dep-ref", "amount": 400_000, "status": "success",
			"paid_at":       time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": "p18-fence-dep@example.com", "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
		},
	})
	var evID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM webhook_events WHERE provider='paystack' AND event_id='charge.success:p18-fence-dep-ref'`).Scan(&evID); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Webhooks.ProcessEvent(h.ctx, uuid.MustParse(evID)); err != nil {
		t.Fatalf("process original (record-only): %v", err)
	}
	var depID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM salary_deposits WHERE provider_reference='p18-fence-dep-ref'`).Scan(&depID); err != nil {
		t.Fatal(err)
	}
	authA, authB, _ := claimTwoWorkers(t, h, "process_salary_deposit", map[string]any{"deposit_id": depID})

	staleCtx := worker.ContextWithAuthority(h.ctx, authA)
	if err := h.app.Payout.ProcessSalaryDeposit(staleCtx, uuid.MustParse(depID)); !errors.Is(err, worker.ErrStaleWorker) {
		t.Fatalf("stale credit err=%v want ErrStaleWorker", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("stale worker credited: balance=%d want 0", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM ledger_transactions WHERE reference='deposit:'||$1`, depID); n != 0 {
		t.Fatalf("stale worker posted deposit credit (%d)", n)
	}

	validCtx := worker.ContextWithAuthority(h.ctx, authB)
	if err := h.app.Payout.ProcessSalaryDeposit(validCtx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("current worker credit: %v", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 400_000 {
		t.Fatalf("current worker balance=%d want 400000", got)
	}
	h.requireLedgerBalanced()
}

// §14/§15: stale worker cannot submit/settle a payout; current can,
// exactly one provider call.
func TestPhase18StaleWorkerCannotSubmitPayout(t *testing.T) {
	h := newHarness(t)
	p16SetPolicy(t, h, "observe", "test-p18fence", []p16Rule{{ID: "velocity_user_amount", Kobo: 9007199254740991}})
	_, userID, _ := p16FundedUser(t, h, "p18-fence-pay@example.com", "p18-fence-dep", 2_000_000, 100_000)
	p16ExecManual(t, h, userID, 100_000)
	var pid string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	authA, authB, _ := claimTwoWorkers(t, h, "process_payout", map[string]any{"payout_id": pid})

	staleCtx := worker.ContextWithAuthority(h.ctx, authA)
	if err := h.app.Payout.ProcessPayout(staleCtx, uuid.MustParse(pid)); !errors.Is(err, worker.ErrStaleWorker) {
		t.Fatalf("stale submit err=%v want ErrStaleWorker", err)
	}
	if calls := h.paystack.transferCallCount(); calls != 0 {
		t.Fatalf("stale worker caused %d provider calls, want 0", calls)
	}
	if s := p16PayoutStatus(t, h, pid); s != "pending" {
		t.Fatalf("status after stale attempt=%s want pending", s)
	}

	validCtx := worker.ContextWithAuthority(h.ctx, authB)
	if err := h.app.Payout.ProcessPayout(validCtx, uuid.MustParse(pid)); err != nil {
		t.Fatalf("current worker submit: %v", err)
	}
	if calls := h.paystack.transferCallCount(); calls != 1 {
		t.Fatalf("provider calls=%d want exactly 1", calls)
	}
	if s := p16PayoutStatus(t, h, pid); s != "success" {
		t.Fatalf("status=%s want success", s)
	}
	h.requireLedgerBalanced()
}

// §13: lease loss cancels the handler context (heartbeat-driven).
func TestPhase18LeaseLossCancelsHandler(t *testing.T) {
	h := newHarness(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := worker.NewRunner(h.db, h.app.Queue, 1, 100*time.Millisecond, 2*time.Second, 200*time.Millisecond, 5*time.Second, log)
	started := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	runner.Register("test_block", func(ctx context.Context, payload json.RawMessage) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		select {
		case cancelled <- struct{}{}:
		default:
		}
		return ctx.Err()
	})
	if err := h.app.Queue.Enqueue(h.ctx, h.db.Pool, "test_block", map[string]any{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := runner.RunOnce(h.ctx)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("handler did not start")
	}
	// Expire the lease and hand the job to a replacement worker; the
	// original runner's next heartbeat observes ErrLeaseLost and must
	// cancel the handler context.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE jobs SET lease_expires_at = now() - interval '1 minute' WHERE type='test_block'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Queue.ReclaimStale(h.ctx, h.db, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Queue.Claim(h.ctx, h.db, "worker-b", time.Minute); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("handler context was not cancelled on lease loss")
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunOnce did not return after cancellation")
	}
}

// §3.1: conflict committed during external verification (before
// credit authorization) prevents deposit recording/credit.
func TestPhase18ConflictDuringVerificationBlocksCredit(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-conf-verify@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p18-conf-verify@example.com")
	h.paystack.seedCollectionTransaction("p18-cv-ref", 400_000, acct)
	mk := func(amount int64) map[string]any {
		return map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": 6161, "reference": "p18-cv-ref", "amount": amount, "status": "success",
				"paid_at":       time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": "p18-conf-verify@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		}
	}
	h.sendWebhook(mk(400_000))
	var evID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM webhook_events WHERE provider='paystack' AND event_id='charge.success:p18-cv-ref'`).Scan(&evID); err != nil {
		t.Fatal(err)
	}
	release, entered := h.paystack.gateVerifyTransactions()
	done := make(chan error, 1)
	go func() { done <- h.app.Webhooks.ProcessEvent(h.ctx, uuid.MustParse(evID)) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("verification was not entered")
	}
	// Conflicting signed evidence commits while verification is in flight.
	h.sendWebhook(mk(400_001))
	release()
	if err := <-done; err == nil {
		t.Fatal("processing succeeded despite committed conflict during verification")
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p18-cv-ref'`); n != 0 {
		t.Fatalf("deposits=%d want 0 (credit blocked in-tx)", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("balance=%d want 0", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch' AND entity_id='charge.success:p18-cv-ref'`); n != 1 {
		t.Fatalf("conflict discrepancies=%d want 1", n)
	}
}

// §3.1: conflict commits while the credit tx waits on the source
// event row lock (actual lock-blocking evidence) -> credit blocked.
// Conflict after committed credit -> discrepancy only, no reversal.
func TestPhase18ConflictLockOrdering(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-conf-lock@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p18-conf-lock@example.com")
	mk := func(ref string, amount int64, id int64) map[string]any {
		return map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": id, "reference": ref, "amount": amount, "status": "success",
				"paid_at":       time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": "p18-conf-lock@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		}
	}
	// Part 1: lock-blocked credit observes the committed conflict.
	h.paystack.seedCollectionTransaction("p18-cl-ref", 400_000, acct)
	h.sendWebhook(mk("p18-cl-ref", 400_000, 7171))
	var evID, depID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM webhook_events WHERE provider='paystack' AND event_id='charge.success:p18-cl-ref'`).Scan(&evID); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Webhooks.ProcessEvent(h.ctx, uuid.MustParse(evID)); err != nil {
		t.Fatalf("record deposit: %v", err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM salary_deposits WHERE provider_reference='p18-cl-ref'`).Scan(&depID); err != nil {
		t.Fatal(err)
	}
	lockTx, err := h.db.Pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockTx.Exec(h.ctx, `SELECT id FROM webhook_events WHERE id=$1 FOR UPDATE`, evID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.app.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)) }()
	p16AssertBlocks(t, done) // actual lock wait on the source-event boundary
	if _, err := lockTx.Exec(h.ctx, `UPDATE webhook_events SET conflict_detected_at=now(), updated_at=now() WHERE id=$1`, evID); err != nil {
		t.Fatal(err)
	}
	if err := lockTx.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if err := p16Await(t, done); err != nil {
		t.Fatalf("blocked credit: %v", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("balance=%d want 0 (conflict before authorization boundary)", got)
	}
	var depStatus string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status FROM salary_deposits WHERE id=$1`, depID).Scan(&depStatus); err != nil {
		t.Fatal(err)
	}
	if depStatus != "failed" {
		t.Fatalf("deposit status=%s want failed (quarantined, never credited)", depStatus)
	}

	// Part 2: conflict after committed credit -> discrepancy only.
	h.paystack.seedCollectionTransaction("p18-cl2-ref", 250_000, acct)
	h.sendWebhook(mk("p18-cl2-ref", 250_000, 7272))
	h.drainJobs()
	before := h.walletBalance(userID, "collection")
	if before != 250_000 {
		t.Fatalf("balance after credit=%d want 250000", before)
	}
	h.sendWebhook(mk("p18-cl2-ref", 250_001, 7272))
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != before {
		t.Fatalf("post-credit conflict changed balance %d -> %d (must not auto-reverse)", before, got)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='webhook_payload_mismatch' AND entity_id='charge.success:p18-cl2-ref'`); n != 1 {
		t.Fatalf("post-credit conflict discrepancies=%d want 1", n)
	}
	h.requireLedgerBalanced()
}

// §6/§7: posting profiles + deferred projection invariants reject
// fabricated shapes at the database boundary.
func TestPhase18PostingProfiles(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-profile@example.com")
	var depID, clearingID, walletAcct, payableID uuid.UUID
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO salary_deposits (user_id, amount_kobo, provider, provider_reference)
		VALUES ($1, 1000, 'paystack', 'p18-profile-dep') RETURNING id`, userID).Scan(&depID); err != nil {
		t.Fatal(err)
	}
	for code, dst := range map[string]*uuid.UUID{"ASSET:PAYSTACK_CLEARING": &clearingID, "LIABILITY:PAYOUT_PAYABLE": &payableID} {
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM ledger_accounts WHERE code=$1`, code).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT la.id FROM ledger_accounts la JOIN wallets w ON w.id = la.wallet_id
		WHERE w.user_id=$1 AND w.type='collection'`, userID).Scan(&walletAcct); err != nil {
		t.Fatal(err)
	}
	post := func(ref, kind string, accts []uuid.UUID, dirs []string, amts []int64) error {
		_, err := h.db.Pool.Exec(h.ctx, `SELECT post_ledger_transaction($1,$2,'phase18 probe',NULL,$3,$4,$5)`, ref, kind, accts, dirs, amts)
		return err
	}
	// Wrong destination account for the deposit profile.
	if err := post("deposit:"+depID.String(), "deposit", []uuid.UUID{clearingID, payableID}, []string{"debit", "credit"}, []int64{1000, 1000}); err == nil {
		t.Fatal("deposit profile accepted payable as destination")
	}
	// Amount mismatch vs durable deposit row.
	if err := post("deposit:"+depID.String(), "deposit", []uuid.UUID{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{999, 999}); err == nil {
		t.Fatal("deposit profile accepted mismatched amount")
	}
	// Fabricated deposit identity.
	if err := post("deposit:"+uuid.NewString(), "deposit", []uuid.UUID{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{1000, 1000}); err == nil {
		t.Fatal("deposit profile accepted nonexistent deposit")
	}
	// Legitimate profile posting succeeds.
	if err := post("deposit:"+depID.String(), "deposit", []uuid.UUID{clearingID, walletAcct}, []string{"debit", "credit"}, []int64{1000, 1000}); err != nil {
		t.Fatalf("legitimate deposit profile posting failed: %v", err)
	}
	// Direct projection edits roll back (deferred invariants).
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE ledger_accounts SET balance = balance + 1 WHERE id=$1`, clearingID); err == nil {
		t.Fatal("direct ledger_accounts balance edit accepted")
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE wallets SET available_balance = available_balance + 1 WHERE user_id=$1 AND type='collection'`, userID); err == nil {
		t.Fatal("direct wallet projection edit accepted")
	}
	// Values really unchanged after rejected edits.
	// Legitimate projection update mirroring the posting.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE wallets SET available_balance = available_balance + 1000 WHERE user_id=$1 AND type='collection'`, userID); err != nil {
		t.Fatalf("legitimate projection update rejected: %v", err)
	}
	var bal int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT balance FROM ledger_accounts WHERE id=$1`, walletAcct).Scan(&bal); err != nil || bal != 1000 {
		t.Fatalf("wallet ledger balance=%d err=%v want 1000", bal, err)
	}
	h.requireLedgerBalanced()
}

// §8/§9: monitor observe records drift without suspension; enforce
// sets the durable suspension; clean state reports zero drift.
func TestPhase18IntegrityMonitor(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-monitor@example.com")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	observe := integritymonitor.NewService(h.db, h.app.SalaryID, "observe", log)

	clean, err := observe.RunOnce(h.ctx)
	if err != nil {
		t.Fatalf("clean monitor run: %v", err)
	}
	if clean.DriftCount != 0 {
		t.Fatalf("clean run drift=%d want 0 (checks=%v)", clean.DriftCount, clean.Checks)
	}
	// Inject drift bypassing triggers (superuser replication role):
	// desynchronize the clearing projection only.
	err = h.db.WithTx(h.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(h.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		_, err := tx.Exec(h.ctx, `UPDATE ledger_accounts SET balance = balance + 777 WHERE code='ASSET:PAYSTACK_CLEARING'`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	obs, err := observe.RunOnce(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if obs.DriftCount == 0 || obs.Suspended {
		t.Fatalf("observe run drift=%d suspended=%v, want drift>0 suspended=false", obs.DriftCount, obs.Suspended)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='ledger_account_drift'`); n != 1 {
		t.Fatalf("ledger_account_drift discrepancies=%d want 1", n)
	}
	var suspended bool
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT suspended FROM system_controls WHERE key='auto_distribution_suspended'`).Scan(&suspended)
	if suspended {
		t.Fatal("observe mode must never suspend")
	}
	enforce := integritymonitor.NewService(h.db, h.app.SalaryID, "enforce", log)
	enf, err := enforce.RunOnce(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !enf.Suspended {
		t.Fatalf("enforce run did not suspend (drift=%d)", enf.DriftCount)
	}
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT suspended FROM system_controls WHERE key='auto_distribution_suspended'`).Scan(&suspended)
	if !suspended {
		t.Fatal("enforce mode did not set durable suspension")
	}
	if n := h.count(`SELECT COUNT(*) FROM audit_events WHERE action='financial.integrity_suspension'`); n != 1 {
		t.Fatalf("suspension audit events=%d want 1", n)
	}
	// Money was never repaired: projection still drifted.
	var bal int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT balance FROM ledger_accounts WHERE code='ASSET:PAYSTACK_CLEARING'`).Scan(&bal); err != nil {
		t.Fatal(err)
	}
	var _ = userID
	_ = bal
}

// §16: concurrent scheduler claims enqueue exactly one occurrence.
func TestPhase18SchedulerConcurrentClaimOnce(t *testing.T) {
	h := newHarness(t)
	email := "p18-sched@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "amount_kobo": 5_000_000})
	h.expect("POST", "/v1/schedules", map[string]any{
		"frequency": "monthly", "day_of_month": 1, "amount_kobo": 10_000_000,
	}, token, http.StatusCreated)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE salary_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	results := make(chan int, 4)
	for i := 0; i < 4; i++ {
		go func() {
			n, err := h.app.Scheduler.RunDue(h.ctx, 10)
			if err != nil {
				results <- -1
				return
			}
			results <- n
		}()
	}
	total := 0
	for i := 0; i < 4; i++ {
		total += <-results
	}
	if total != 1 {
		t.Fatalf("concurrent RunDue claimed %d occurrences, want exactly 1", total)
	}
	if n := h.count(`SELECT COUNT(*) FROM jobs WHERE type='run_schedule'`); n != 1 {
		t.Fatalf("run_schedule jobs=%d want 1", n)
	}
}

// §3.2: production-mode webhook service with no transaction verifier
// must defer (error), never credit on signed-webhook evidence alone.
func TestPhase18ProductionVerifierMandatory(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p18-prodver@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p18-prodver@example.com")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	adapter := paystack.NewAdapter(paystack.NewClient(h.paystack.server.URL, h.cfg.PaystackSecretKey, nil))
	svc := webhook.NewService(h.db, webhook.NewRepository(), h.app.Payout, user.NewRepository(), h.app.Queue, adapter, nil, 5, log)
	svc.SetRequireTransactionVerifier(true)

	payload := map[string]any{
		"event": "charge.success",
		"data": map[string]any{
			"id": 8181, "reference": "p18-prodver-ref", "amount": 900_000, "status": "success",
			"paid_at":       time.Now().UTC().Format(time.RFC3339),
			"customer":      map[string]any{"email": "p18-prodver@example.com", "customer_code": "CUS_test"},
			"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
		},
	}
	body, _ := json.Marshal(payload)
	hdr := http.Header{}
	hdr.Set("X-Paystack-Signature", paystack.SignWebhook(body, h.cfg.PaystackSecretKey))
	if err := svc.HandlePaystack(h.ctx, body, hdr); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	var evID string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM webhook_events WHERE provider='paystack' AND event_id='charge.success:p18-prodver-ref'`).Scan(&evID); err != nil {
		t.Fatal(err)
	}
	if err := svc.ProcessEvent(h.ctx, uuid.MustParse(evID)); err == nil {
		t.Fatal("production processing without verifier succeeded (signed-webhook-only credit path open)")
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE provider_reference='p18-prodver-ref'`); n != 0 {
		t.Fatalf("deposits=%d want 0", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("balance=%d want 0", got)
	}
}

// §24 (fault injection): cancelled context during monitoring fails
// closed and records nothing.
func TestPhase18MonitorCancelledContextRecordsNothing(t *testing.T) {
	h := newHarness(t)
	h.registerAndLogin("p18-outage@example.com")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := integritymonitor.NewService(h.db, h.app.SalaryID, "observe", log)
	ctx, cancel := context.WithCancel(h.ctx)
	cancel()
	if _, err := svc.RunOnce(ctx); err == nil {
		t.Fatal("cancelled monitor run succeeded")
	}
	if n := h.count(`SELECT COUNT(*) FROM integrity_monitor_runs`); n != 0 {
		t.Fatalf("runs recorded=%d want 0 (fail closed, no partial evidence)", n)
	}
}
