package tests

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"testing"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/google/uuid"
)

// setDurableSuspension writes the DB-coordinated control row directly
// (ResetDB truncates the migration-seeded row, so tests upsert it).
func (h *harness) setDurableSuspension(t *testing.T, suspended bool) {
	t.Helper()
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO system_controls (key, suspended, reason, updated_by)
		VALUES ('auto_distribution_suspended', $1, 'test', 'test')
		ON CONFLICT (key) DO UPDATE SET suspended = EXCLUDED.suspended`, suspended); err != nil {
		t.Fatalf("set durable suspension=%v: %v", suspended, err)
	}
}

// Phase 10D.1 A/B: durable fair progress for periodic reversal verification
// across >50 deposits (previously-checked, newly arriving, newest-reversed).
func TestPhase10D1_ReversalMonitoringFairProgress(t *testing.T) {
	h := newHarness(t)
	email := "d1-page@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	for i := 0; i < 60; i++ {
		ref := fmt.Sprintf("d1page_ref_%02d", i)
		h.sendDepositWithSender(ref, 1_000_000, email, "ACME LTD", "058", "0011223344", "Salary")
		h.recordAndConfirmDeposit(userID, ref)
	}
	h.drainJobs()
	// The NEWEST 10 are reversed at the provider; the oldest 50 healthy.
	// A newest-first pass would check healthy deposits first and could
	// starve the reversed tail; last-checked rotation must reach them.
	h.paystack.mu.Lock()
	for i := 50; i < 60; i++ {
		h.paystack.transactions[fmt.Sprintf("d1page_ref_%02d", i)]["status"] = "reversed"
	}
	h.paystack.mu.Unlock()

	checked1, reversed1, err := h.app.Payout.VerifyDepositReversals(h.ctx, 50)
	if err != nil {
		t.Fatalf("pass1: %v", err)
	}
	if checked1 != 50 || reversed1 != 0 {
		t.Fatalf("pass1 checked=%d reversed=%d, want 50/0 (oldest healthy first)", checked1, reversed1)
	}
	checkedAt := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE reversal_checked_at IS NOT NULL`)
	if checkedAt != 50 {
		t.Fatalf("checked_at rows=%d, want 50 durable progress marks", checkedAt)
	}
	checked2, reversed2, err := h.app.Payout.VerifyDepositReversals(h.ctx, 50)
	if err != nil {
		t.Fatalf("pass2: %v", err)
	}
	if reversed2 != 10 {
		t.Fatalf("pass2 reversed=%d, want 10 (newest reached, no starvation)", reversed2)
	}
	_ = checked2
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE classification_status='held_reversed'`); n != 10 {
		t.Fatalf("held_reversed=%d, want 10", n)
	}
	// Restart recovery: progress lives in the DB, a fresh pass (simulating
	// a restarted worker) finds nothing new to reverse.
	checked3, reversed3, err := h.app.Payout.VerifyDepositReversals(h.ctx, 50)
	if err != nil || reversed3 != 0 {
		t.Fatalf("pass3 reversed=%d err=%v, want 0/nil", reversed3, err)
	}
	_ = checked3
	h.reconcileOK(t, userID)
}

// Phase 10D.1 A: DB-coordinated suspension across instances with opposite
// config flags; crediting continues; manual override preserved.
func TestPhase10D1_GlobalSuspensionAcrossInstances(t *testing.T) {
	h := newHarness(t)
	email := "d1-suspend@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})

	// Instance B: config says NOT suspended. DB flag will say suspended.
	cfgB := testConfig(sharedDSN, h.paystack.server.URL, h.bytid.server.URL, h.monnify.server.URL)
	cfgB.AutoDistributionSuspended = false
	appB, err := app.New(h.ctx, cfgB, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("build instance B: %v", err)
	}
	defer appB.Close()

	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	adminToken, _ := h.login(email)
	// Phase 12: the direct-SQL promotion bumped token_version (trigger),
	// so the pre-promotion owner token is revoked; re-login for a live one.
	token, _ = h.login(email)

	h.sendDepositWithSender("d1_susp_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "d1_susp_ref")
	depID := h.findDepositID(t, "d1_susp_ref")

	// Turn ON the durable suspension through instance A's admin API.
	st, resp, _ := h.do("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": true, "reason": "audit"}, adminToken, nil)
	if st != http.StatusOK {
		t.Fatalf("set suspension status=%d resp=%v", st, resp)
	}
	// Instance B (config false) must still hold: DB coordination wins.
	if err := appB.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("B process under DB suspension: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions=%d, want 0 under DB suspension", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 50_000_000 {
		t.Fatalf("collection=%d, want 50000000 (crediting preserved)", got)
	}
	// Manual owner execution still works while suspended.
	st, resp = h.apiPost(t, "/v1/splits/execute", token, map[string]any{"amount_kobo": 50_000_000},
		map[string]string{"Idempotency-Key": "d1-susp-manual"})
	if st != http.StatusAccepted {
		t.Fatalf("manual under suspension status=%d resp=%v", st, resp)
	}
	if got := h.walletBalance(userID, "savings"); got != 5_000_000 {
		t.Fatalf("savings after manual=%d, want 5000000", got)
	}
	// Lift suspension via API (Phase 14: dual approval consumed);
	// B now distributes the remainder exactly once.
	resumeIntent := h.p14ApproveFor(t, adminToken, "salary.resume", "global", "p10d1-resume-1")
	st, _, _ = h.do("PUT", "/v1/admin/salary-identification/suspension",
		map[string]any{"suspended": false, "reason": "audit done", "approval_intent_id": resumeIntent}, adminToken, nil)
	if st != http.StatusOK {
		t.Fatalf("lift suspension status=%d", st)
	}
	if err := appB.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depID)); err != nil {
		t.Fatalf("B process after lift: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=$1`, depID); n != 1 {
		t.Fatalf("webhook executions=%d, want 1", n)
	}
	// Held notification deduped to exactly one row for this deposit.
	if n := h.count(`SELECT COUNT(*) FROM notifications WHERE dedupe_key=$1`, "held:"+depID); n != 1 {
		t.Fatalf("held notifications=%d, want 1", n)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D.1 C: partial verified reversal accounting reconciles exactly.
func TestPhase10D1_PartialReversalAccounting(t *testing.T) {
	h := newHarness(t)
	email := "d1-partial@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("d1_partial_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "d1_partial_ref")
	h.drainJobs()
	// Distributed: savings 5M moved; collection 45M; identified 45M.
	if got := h.walletBalance(userID, "collection"); got != 45_000_000 {
		t.Fatalf("collection pre-reversal=%d, want 45000000", got)
	}
	depID := h.findDepositID(t, "d1_partial_ref")
	// Partial verified reversal of ₦200,000 (20,000,000 kobo) only.
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(depID), 20_000_000); err != nil {
		t.Fatalf("partial reversal: %v", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 25_000_000 {
		t.Fatalf("collection post-partial=%d, want 25000000 (20M debited)", got)
	}
	ident, _, deficit := h.balancesOf(t, userID)
	if ident != 25_000_000 || deficit != 0 {
		t.Fatalf("provenance ident=%d deficit=%d, want 25000000/0 (partial debit, no deficit)", ident, deficit)
	}
	// Ledger compensating posting exists for exactly the debited amount.
	var ledgerSum int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COALESCE(SUM(e.amount_kobo),0) FROM ledger_entries e
		JOIN ledger_transactions t ON t.id = e.transaction_id
		WHERE t.reference = $1 AND e.direction = 'debit'`, "deposit_reversal:"+depID).Scan(&ledgerSum); err != nil {
		t.Fatal(err)
	}
	if ledgerSum != 20_000_000 {
		t.Fatalf("ledger compensating debit=%d, want 20000000", ledgerSum)
	}
	// Deposit is held_reversed (conservative), remainder identified frozen
	// from automation but still counted; activation gap is zero.
	if cls := h.classificationOf(t, "d1_partial_ref"); cls != "held_reversed" {
		t.Fatalf("classification=%s, want held_reversed", cls)
	}
	report, err := h.app.SalaryID.ActivationReport(h.ctx, h.db.Pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range report {
		if u.UserID.String() == userID {
			if u.HasDrift || u.CoverageGapKobo != 0 {
				t.Fatalf("activation drift after partial reversal: %+v", u)
			}
		}
	}
	// Duplicate partial reversal: idempotent, no second debit/deficit.
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(depID), 5_000_000); err != nil {
		t.Fatalf("duplicate partial reversal: %v", err)
	}
	if got := h.walletBalance(userID, "collection"); got != 25_000_000 {
		t.Fatalf("collection after duplicate partial=%d, want 25000000", got)
	}
	if ident, _, deficit := h.balancesOf(t, userID); ident != 25_000_000 || deficit != 0 {
		t.Fatalf("provenance after duplicate partial ident=%d deficit=%d, want 25000000/0", ident, deficit)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D.1 B: provider outage never marks progress or debits; rotation
// reaches a previously checked deposit even while new deposits arrive.
func TestPhase10D1_ReversalMonitoringOutageAndRotation(t *testing.T) {
	h := newHarness(t)
	email := "d1-rotation@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	var refs []string
	for i := 0; i < 8; i++ {
		ref := fmt.Sprintf("d1rot_ref_%02d", i)
		refs = append(refs, ref)
		h.sendDepositWithSender(ref, 1_000_000, email, "ACME LTD", "058", "0011223344", "Salary")
		h.recordAndConfirmDeposit(userID, ref)
	}
	h.drainJobs()
	collectionBefore := h.walletBalance(userID, "collection")

	// Outage: verification fails transiently (HTTP 500 -> ambiguous).
	// Bounded to 2 attempts so the shared circuit breaker stays closed
	// (breaker behaviour is covered by the gateway/resilience suites).
	h.paystack.failVerifyTransactions(true)
	checked, reversed, err := h.app.Payout.VerifyDepositReversals(h.ctx, 2)
	if err != nil {
		t.Fatalf("outage pass: %v", err)
	}
	if checked != 0 || reversed != 0 {
		t.Fatalf("outage pass checked=%d reversed=%d, want 0/0", checked, reversed)
	}
	if n := h.count(`SELECT COUNT(*) FROM salary_deposits WHERE reversal_checked_at IS NOT NULL`); n != 0 {
		t.Fatalf("checked marks during outage=%d, want 0 (no false progress)", n)
	}
	if got := h.walletBalance(userID, "collection"); got != collectionBefore {
		t.Fatalf("collection changed during outage: %d -> %d", collectionBefore, got)
	}

	// Recovery: one early deposit is now reversed at the provider.
	h.paystack.failVerifyTransactions(false)
	h.paystack.mu.Lock()
	h.paystack.transactions[refs[0]]["status"] = "reversed"
	h.paystack.mu.Unlock()
	if _, reversed, err = h.app.Payout.VerifyDepositReversals(h.ctx, 8); err != nil || reversed != 1 {
		t.Fatalf("recovery pass reversed=%d err=%v, want 1/nil", reversed, err)
	}

	// Rotation fairness: refs[1] has already been checked once and is now
	// reversed; six brand-new deposits arrive afterwards. A NULLS-FIRST
	// ordering would always serve never-checked arrivals first and starve
	// the re-check, so refs[1] must still be reached within one bounded pass.
	h.paystack.mu.Lock()
	h.paystack.transactions[refs[1]]["status"] = "reversed"
	h.paystack.mu.Unlock()
	for i := 0; i < 6; i++ {
		ref := fmt.Sprintf("d1rot_new_%02d", i)
		h.sendDepositWithSender(ref, 1_000_000, email, "ACME LTD", "058", "0011223344", "Salary")
		h.recordAndConfirmDeposit(userID, ref)
	}
	h.drainJobs()
	_, reversed, err = h.app.Payout.VerifyDepositReversals(h.ctx, 4)
	if err != nil {
		t.Fatalf("rotation pass: %v", err)
	}
	if reversed != 1 {
		t.Fatalf("rotation pass reversed=%d, want 1 (previously checked deposit must not starve behind new arrivals)", reversed)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D.1 C: full reversal when every kobo was already externalised to
// savings: nothing is assumed recoverable, the whole amount is a visible
// deficit, duplicate calls never double-count, and unrelated unconfirmed
// funds are never silently consumed.
func TestPhase10D1_FullReversalFullyExternalised(t *testing.T) {
	h := newHarness(t)
	email := "d1-external@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 10000, "priority": 10})
	h.sendDepositWithSender("d1_ext_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "d1_ext_ref")
	h.drainJobs()
	// All ₦500k moved to savings; collection is empty.
	if got := h.walletBalance(userID, "savings"); got != 50_000_000 {
		t.Fatalf("savings=%d, want 50000000", got)
	}
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection=%d, want 0 before reversal", got)
	}
	depID := h.findDepositID(t, "d1_ext_ref")
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(depID), 50_000_000); err != nil {
		t.Fatalf("full externalised reversal: %v", err)
	}
	// No wallet funds existed: nothing is fabricated or overdrawn.
	if got := h.walletBalance(userID, "collection"); got != 0 {
		t.Fatalf("collection=%d, want 0 (never overdraw)", got)
	}
	if got := h.walletBalance(userID, "savings"); got != 50_000_000 {
		t.Fatalf("savings=%d, want 50000000 (externalised funds never clawed back silently)", got)
	}
	ident, _, deficit := h.balancesOf(t, userID)
	if ident != 0 || deficit != 50_000_000 {
		t.Fatalf("provenance ident=%d deficit=%d, want 0/50000000 (outstanding liability fully visible)", ident, deficit)
	}
	// Accounting identity: reversed = wallet debited + deficit created.
	var walletDebit, deficitEntry int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM ledger_entries e
		JOIN ledger_transactions t ON t.id = e.transaction_id
		WHERE t.reference = $1 AND e.direction = 'debit'`, "deposit_reversal:"+depID).Scan(&walletDebit); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT COALESCE(SUM(amount_kobo),0) FROM provenance_entries
		WHERE salary_deposit_id=$1 AND kind='reversal_debit' AND bucket='deficit'`, uuid.MustParse(depID)).Scan(&deficitEntry); err != nil {
		t.Fatal(err)
	}
	if walletDebit+deficitEntry != 50_000_000 {
		t.Fatalf("accounting: wallet_debit %d + deficit %d != reversed 50000000", walletDebit, deficitEntry)
	}
	// Duplicate full reversal: no extra deficit.
	if err := h.app.Payout.HandleVerifiedDepositReversal(h.ctx, uuid.MustParse(depID), 50_000_000); err != nil {
		t.Fatalf("duplicate full reversal: %v", err)
	}
	if _, _, deficit := h.balancesOf(t, userID); deficit != 50_000_000 {
		t.Fatalf("deficit after duplicate=%d, want 50000000 (no double count)", deficit)
	}
	// Unrelated unconfirmed funds arriving afterwards are not consumed to
	// hide the deficit: the liability stays visible until a confirmed
	// deposit covers it explicitly.
	h.sendDepositWithSender("d1_ext_unconf", 10_000_000, email, "Friend Person", "058", "0011223344", "Salary for July")
	h.drainJobs()
	ident, unconf, deficit := h.balancesOf(t, userID)
	if ident != 0 || deficit != 50_000_000 || unconf != 10_000_000 {
		t.Fatalf("after unrelated deposit ident=%d unconf=%d deficit=%d, want 0/10000000/50000000", ident, unconf, deficit)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D.1 A: the durable DB flag also gates the scheduler (not just the
// per-instance config), and lifting it restores exactly-once execution.
func TestPhase10D1_GlobalSuspensionSchedulerAndRecovery(t *testing.T) {
	h := newHarness(t)
	email := "d1-sched@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	h.sendDepositWithSender("d1_sched_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "d1_sched_ref")
	h.drainJobs()
	h.expect("POST", "/v1/schedules", map[string]any{
		"frequency": "monthly", "day_of_month": 25, "amount_kobo": 10_000_000,
	}, token, http.StatusCreated)
	h.setDurableSuspension(t, true)
	// Operational visibility: admin health and status report the durable
	// state, not just this instance's config flag (which is false here).
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	adminToken, _ := h.login(email)
	st, resp, _ := h.do("GET", "/v1/admin/health", nil, adminToken, nil)
	if st != http.StatusOK {
		t.Fatalf("admin health status=%d", st)
	}
	sal := resp["data"].(map[string]any)["salary_identification"].(map[string]any)
	if sal["auto_distribution_suspended"] != true {
		t.Fatalf("health suspension=%v, want true (durable row)", sal["auto_distribution_suspended"])
	}
	st, resp, _ = h.do("GET", "/v1/admin/salary-identification/status", nil, adminToken, nil)
	if st != http.StatusOK || resp["data"].(map[string]any)["auto_distribution_suspended"] != true {
		t.Fatalf("admin status suspension=%v st=%d, want true/200", resp["data"], st)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE salary_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Scheduler.RunDue(h.ctx, 10); err != nil {
		t.Fatalf("RunDue under DB suspension: %v", err)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE source='scheduled'`); n != 0 {
		t.Fatalf("scheduled executions under DB suspension=%d, want 0", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM notifications WHERE dedupe_key LIKE 'schedule_skip:%'`); n != 1 {
		t.Fatalf("schedule skip notifications=%d, want 1", n)
	}
	// Lift through the durable control row; the scheduler resumes once.
	h.setDurableSuspension(t, false)
	if st, resp, _ := h.do("GET", "/v1/admin/salary-identification/status", nil, adminToken, nil); st != http.StatusOK ||
		resp["data"].(map[string]any)["auto_distribution_suspended"] != false {
		t.Fatalf("admin status after lift=%v st=%d, want false/200", resp["data"], st)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE salary_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Scheduler.RunDue(h.ctx, 10); err != nil {
		t.Fatalf("RunDue after lift: %v", err)
	}
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE source='scheduled'`); n != 1 {
		t.Fatalf("scheduled executions after lift=%d, want 1", n)
	}
	h.reconcileOK(t, userID)
}

// Phase 10D.1 A: concurrent workers honour the durable suspension, a
// coordination failure fails closed, a fresh instance still sees the flag,
// and exactly-once distribution resumes after the lift.
func TestPhase10D1_GlobalSuspensionConcurrentWorkersAndDBCoordination(t *testing.T) {
	h := newHarness(t)
	email := "d1-concurrent@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	h.createRule(token, map[string]any{"name": "Savings", "type": "savings", "percentage_bps": 1000, "priority": 10})
	// Suspend first: deposits arriving while suspended must still be
	// credited, but never distributed by the jobs they enqueue.
	h.setDurableSuspension(t, true)
	refs := []string{"d1_cc_a", "d1_cc_b"}
	for _, ref := range refs {
		h.sendDepositWithSender(ref, 20_000_000, email, "ACME LTD", "058", "0011223344", "Salary")
		h.recordAndConfirmDeposit(userID, ref)
	}
	h.drainJobs()
	if got := h.walletBalance(userID, "collection"); got != 40_000_000 {
		t.Fatalf("collection=%d, want 40000000 (crediting preserved)", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions under suspension=%d, want 0", n)
	}
	process := func(id string) {
		_ = h.app.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(id))
	}
	var wg sync.WaitGroup
	for _, ref := range refs {
		id := h.findDepositID(t, ref)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(id string) { defer wg.Done(); process(id) }(id)
		}
	}
	wg.Wait()
	if n := h.count(`SELECT COUNT(*) FROM split_executions`); n != 0 {
		t.Fatalf("executions under concurrent suspension=%d, want 0", n)
	}

	// Database coordination failure: the control table is unreachable.
	// The distribution must fail closed (held, never split) and recover
	// once coordination is restored.
	depA := h.findDepositID(t, refs[0])
	if _, err := h.db.Pool.Exec(h.ctx, `ALTER TABLE system_controls RENAME TO system_controls_audit_hidden`); err != nil {
		t.Fatal(err)
	}
	restored := false
	defer func() {
		if !restored {
			_, _ = h.db.Pool.Exec(h.ctx, `ALTER TABLE system_controls_audit_hidden RENAME TO system_controls`)
		}
	}()
	process(depA)
	if _, err := h.db.Pool.Exec(h.ctx, `ALTER TABLE system_controls_audit_hidden RENAME TO system_controls`); err != nil {
		t.Fatal(err)
	}
	restored = true
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=$1`, depA); n != 0 {
		t.Fatalf("executions after coordination failure=%d, want 0 (fail closed)", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 40_000_000 {
		t.Fatalf("collection after coordination failure=%d, want 40000000", got)
	}

	// Fresh instance (process restart equivalent): no in-memory state, the
	// durable row still suspends a config-false instance.
	cfgB := testConfig(sharedDSN, h.paystack.server.URL, h.bytid.server.URL, h.monnify.server.URL)
	cfgB.AutoDistributionSuspended = false
	appB, err := app.New(h.ctx, cfgB, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("build instance B: %v", err)
	}
	if err := appB.Payout.ProcessSalaryDeposit(h.ctx, uuid.MustParse(depA)); err != nil {
		t.Fatalf("fresh instance process under DB suspension: %v", err)
	}
	appB.Close()
	if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=$1`, depA); n != 0 {
		t.Fatalf("executions from fresh instance under suspension=%d, want 0", n)
	}

	// Lift: concurrent workers now distribute each deposit exactly once.
	h.setDurableSuspension(t, false)
	for _, ref := range refs {
		id := h.findDepositID(t, ref)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(id string) { defer wg.Done(); process(id) }(id)
		}
	}
	wg.Wait()
	for _, ref := range refs {
		if n := h.count(`SELECT COUNT(*) FROM split_executions WHERE salary_deposit_id=$1`, h.findDepositID(t, ref)); n != 1 {
			t.Fatalf("executions for %s after lift=%d, want exactly 1", ref, n)
		}
	}
	h.reconcileOK(t, userID)
}

// Phase 10D.1 A: a payout submitted before suspension stays safely
// reconcilable while automatic distribution is held.
func TestPhase10D1_SubmittedPayoutReconcilableUnderSuspension(t *testing.T) {
	h := newHarness(t)
	email := "d1-payout@example.com"
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID, "priority": 10})
	h.sendDepositWithSender("d1_payout_ref", 50_000_000, email, "ACME LTD", "058", "0011223344", "Salary for June")
	h.recordAndConfirmDeposit(userID, "d1_payout_ref")
	// Provider executes the transfer but the response is lost, and the
	// immediate verification also fails: ambiguous outcome, payout left
	// submitted-but-unsettled (L3 pattern).
	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerify()
	h.drainJobs()
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status='processing'`); n != 1 {
		t.Fatalf("processing payouts=%d, want 1 ambiguous submission (success=%d failed=%d all=%d intents=%d)",
			n,
			h.count(`SELECT COUNT(*) FROM payouts WHERE status='success'`),
			h.count(`SELECT COUNT(*) FROM payouts WHERE status='failed'`),
			h.count(`SELECT COUNT(*) FROM payouts`),
			h.count(`SELECT COUNT(*) FROM payment_intents`))
	}
	h.setDurableSuspension(t, true)
	// Reconciliation only picks up intents older than 2 minutes; backdate
	// the submission instead of sleeping.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
		t.Fatalf("reconcile under suspension: %v", err)
	}
	if n := h.count(`SELECT COUNT(*) FROM payouts WHERE status='success'`); n != 1 {
		t.Fatalf("successful payouts=%d, want 1 (existing submission reconciled)", n)
	}
	h.requireLedgerBalanced()
	h.reconcileOK(t, userID)
}
