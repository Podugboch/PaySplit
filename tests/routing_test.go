package tests

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/internal/worker"
	"github.com/google/uuid"
)

func newRoutingHarness(t *testing.T, mutate func(*config.Config)) *harness {
	t.Helper()
	testsupport.ResetDB(t, sharedDB)
	ps := newFakePaystack(t)
	bt := newFakeBytid(t)
	mn := newFakeMonnify(t)
	cfg := testConfig(sharedDSN, ps.server.URL, bt.server.URL, mn.server.URL)
	cfg.RoutingAutoFailoverEnabled = true
	cfg.RoutingRequireVerification = true
	cfg.RoutingPrimaryProvider = "paystack"
	cfg.RoutingSecondaryProvider = "monnify"
	cfg.RoutingSecondaryPriority = 100
	cfg.RoutingMaxFailoverAttempts = 1
	cfg.RoutingFundingFreshness = 10 * time.Minute
	cfg.RoutingDecisionTimeout = 5 * time.Second
	cfg.RoutingRecoveryStablePeriod = 30 * time.Second
	cfg.RoutingPaystackTransferEnabled = true
	cfg.RoutingMonnifyTransferEnabled = true
	cfg.RoutingPaystackVerified = true
	cfg.RoutingMonnifyVerified = true
	// Fresh verified funding for both providers unless a test overrides.
	if mutate != nil {
		mutate(cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ctx = worker.ContextWithInternalOrigin(ctx, "test-harness-routing")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		cancel()
		t.Fatalf("build routing app: %v", err)
	}
	// Probe both providers so routing health is known (connectivity only).
	a.CheckProviders(ctx)
	srv := httptest.NewServer(a.Router)
	h := &harness{t: t, app: a, server: srv, db: sharedDB, cfg: cfg, runner: a.NewRunner(), paystack: ps, bytid: bt, monnify: mn, ctx: ctx}
	t.Cleanup(func() {
		srv.Close()
		cancel()
		a.Close()
	})
	// F4: routing eligibility requires scoped verification EVIDENCE (the
	// ROUTING_*_VERIFIED=true flags above no longer suffice alone). Seed
	// passed transfer_initiation evidence in each descriptor's actual
	// environment: Paystack test key -> sandbox; the fake Monnify base URL
	// is not a sandbox host string, so its descriptor environment derives
	// as production — seed accordingly (see F4 tests for env scoping).
	h.seedVerificationEvidence("paystack", "sandbox", "transfer_initiation", "passed", nil)
	h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "passed", nil)
	return h
}

// seedVerificationEvidence inserts one verification evidence record.
func (h *harness) seedVerificationEvidence(provider, env, capability, result string, expiresAt *time.Time) {
	h.t.Helper()
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO provider_verification_evidence
		(provider, environment, capability, method, result, evidence_ref, verified_at, expires_at, actor)
		VALUES ($1,$2,$3,'automated_test_seed',$4,'test-harness-seed',now(),$5,'test')`,
		provider, env, capability, result, expiresAt); err != nil {
		h.t.Fatalf("seed verification evidence: %v", err)
	}
}

// seedRoutingFunding inserts an authoritative funding snapshot.
func (h *harness) seedRoutingFunding(provider string, availableKobo int64) {
	h.t.Helper()
	// Source 'provider_api' simulates a provider-retrieved balance from
	// the fake provider (the only kind that may authorize failover).
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO provider_funding_snapshots
		(provider, currency, available_kobo, fee_kobo, status, verified_at, source)
		VALUES ($1,'NGN',$2,0,'verified',now(),'provider_api')`, provider, availableKobo); err != nil {
		h.t.Fatalf("seed funding %s: %v", provider, err)
	}
}

func (h *harness) seedMonnifyMapping(beneficiaryID string) {
	h.t.Helper()
	if _, err := h.db.Pool.Exec(h.ctx, `INSERT INTO beneficiary_provider_mappings
		(beneficiary_id, provider, bank_code, status) VALUES ($1,'monnify','058','verified')
		ON CONFLICT (beneficiary_id, provider) DO NOTHING`, beneficiaryID); err != nil {
		h.t.Fatalf("seed monnify mapping: %v", err)
	}
}

// setupRoutingPayout creates one deterministic payout of 10,000,000 kobo
// reserved from a 20,000,000 kobo deposit, WITHOUT processing the payout job.
func (h *harness) setupRoutingPayout(email string) (token, userID, payoutID string) {
	h.t.Helper()
	token0, _, uid := h.registerAndLogin(email)
	h.setTier(uid, 3)
	benID := h.createBeneficiary(token0)
	h.seedMonnifyMapping(benID)
	h.seedRoutingFunding("paystack", 1_000_000_000)
	h.seedRoutingFunding("monnify", 1_000_000_000)
	h.createRule(token0, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})
	h.sendDeposit(email+"_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(uid, email+"_ref")
	// Process jobs until the payout exists (webhook + deposit jobs; older
	// queued jobs from earlier setup steps may run first). Stop before the
	// payout job itself so tests control ProcessPayout directly.
	var pid string
	for i := 0; i < 6; i++ {
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE status='pending' LIMIT 1`).Scan(&pid); err == nil {
			break
		}
		worked, err := h.runner.RunOnce(h.ctx)
		if err != nil || !worked {
			h.t.Fatalf("setup job %d: worked=%v err=%v", i, worked, err)
		}
	}
	if pid == "" {
		h.t.Fatalf("setup payout not created")
	}
	return token0, uid, pid
}

func (h *harness) payoutStatus(payoutID string) string {
	h.t.Helper()
	var s string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT status FROM payouts WHERE id=$1`, payoutID).Scan(&s); err != nil {
		h.t.Fatalf("payout status: %v", err)
	}
	return s
}

func (h *harness) settleCount(payoutID string) int {
	h.t.Helper()
	return h.count(`SELECT COUNT(*) FROM ledger_transactions WHERE reference=$1`, "payout_settle:"+payoutID)
}

func TestRoutingDisabledByDefaultNeverFailsOver(t *testing.T) {
	h := newHarness(t)
	_, userID, payoutID := h.setupRoutingPayout("routing-off@example.com")
	h.paystack.failNextTransfer()
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed", s)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls = %d, want 0 (failover disabled by default)", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want released 20000000", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM payment_attempts`); n != 1 {
		t.Fatalf("attempts = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

// tripPaystackCircuit opens the Paystack transfer-initiation circuit with a
// sacrificial payout whose response is dropped (ambiguous, resolved via
// the original provider), so subsequent payouts exercise the proven
// pre-submission reroute path. Caller must use
// BreakerFailureThreshold=1 and no other payout may be pending.
func tripPaystackCircuit(t *testing.T, h *harness, email string) {
	t.Helper()
	_, _, payoutA := h.setupRoutingPayout(email)
	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerifyN(10)
	pa := uuid.MustParse(payoutA)
	if err := h.app.Payout.ProcessPayout(h.ctx, pa); err != nil {
		t.Fatalf("trip process: %v", err)
	}
	h.paystack.dropNextVerifyN(0)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes' WHERE payout_id=$1`, payoutA); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
		t.Fatalf("trip reconcile: %v", err)
	}
}

// tripPaystackCircuitBare is tripPaystackCircuit without seeding any
// routing funding snapshots or bank mappings, for gate tests that must
// control seeding themselves.
func tripPaystackCircuitBare(t *testing.T, h *harness, email string) {
	t.Helper()
	token, _, userID := h.registerAndLogin(email)
	h.setTier(userID, 3)
	benID := h.createBeneficiary(token)
	h.createRule(token, map[string]any{"name": "Trip", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})
	h.sendDeposit(email+"_ref", 20_000_000, email)
	h.recordAndConfirmDeposit(userID, email+"_ref")
	// Run until the payout exists (webhook + classify + deposit jobs;
	// count is an implementation detail — intent is "payout pending").
	var payoutA string
	for i := 0; i < 8; i++ {
		if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending'`, userID).Scan(&payoutA); err == nil {
			break
		}
		worked, err := h.runner.RunOnce(h.ctx)
		if err != nil || !worked {
			t.Fatalf("trip setup job %d: worked=%v err=%v", i, worked, err)
		}
	}
	if payoutA == "" {
		t.Fatalf("trip payout: not created after setup jobs")
	}
	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerifyN(10)
	pa := uuid.MustParse(payoutA)
	if err := h.app.Payout.ProcessPayout(h.ctx, pa); err != nil {
		t.Fatalf("trip process: %v", err)
	}
	h.paystack.dropNextVerifyN(0)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes' WHERE payout_id=$1`, payoutA); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
		t.Fatalf("trip reconcile: %v", err)
	}
}

func TestRoutingTerminalFailureNeverFailsOver(t *testing.T) {
	// F3 policy: a post-submission terminal failure (provider-reported
	// FAILED status) must NEVER resubmit the obligation to a second
	// provider. The payout fails through the single-provider path.
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("routing-term-nofo@example.com")
	h.paystack.failNextTransfer() // provider-reported failed on attempt 1
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed (no post-submission failover)", s)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack calls = %d, want 1", n)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls = %d, want 0 (terminal failure must not fail over)", n)
	}
	var providers []string
	rows, err := h.db.Pool.Query(h.ctx, `SELECT provider FROM payment_attempts ORDER BY attempt_no`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var pv string
		_ = rows.Scan(&pv)
		providers = append(providers, pv)
	}
	if len(providers) != 1 || providers[0] != "paystack" {
		t.Fatalf("attempt providers = %v, want [paystack]", providers)
	}
	if n := h.settleCount(payoutID); n != 0 {
		t.Fatalf("settle ledger txns = %d, want 0", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want released 20000000", got)
	}
	if n := h.count(`SELECT COUNT(*) FROM routing_decisions WHERE decision='failover'`); n != 0 {
		t.Fatalf("failover decisions = %d, want 0", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM provider_funding_reservations WHERE provider='paystack' AND status='released'`); n != 1 {
		t.Fatalf("released paystack reservations = %d, want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM provider_funding_reservations WHERE provider='monnify'`); n != 0 {
		t.Fatalf("monnify reservations = %d, want 0", n)
	}
	h.requireLedgerBalanced()
}

func TestRoutingAmbiguousOutcomeNeverFailsOver(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("routing-ambig@example.com")
	h.paystack.succeedThenDropNextTransfer() // provider executed, response lost
	h.paystack.dropNextVerifyN(10)           // verification also unavailable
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
		t.Fatalf("intent = %s, want unknown", intentState)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls = %d, want 0 for ambiguous outcome", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d, want reserved 10000000", got)
	}
	// Reconciliation through the ORIGINAL provider resolves it; a second
	// ProcessPayout call must verify, never resubmit.
	callsBefore := h.paystack.transferCallCount()
	h.paystack.dropNextVerifyN(0) // provider verification available again
	// Reconciliation only picks up intents untouched for 2 minutes.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes' WHERE payout_id=$1`, payoutID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("after reconcile status = %s", s)
	}
	if n := h.paystack.transferCallCount(); n != callsBefore {
		t.Fatalf("paystack resubmitted during reconcile: before=%d after=%d", callsBefore, n)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls after reconcile = %d", n)
	}
	if n := h.settleCount(payoutID); n != 1 {
		t.Fatalf("settle count = %d", n)
	}
	h.requireLedgerBalanced()
}

func TestRoutingSecondaryGatesBlockFailover(t *testing.T) {
	// F3-era gates test: with the primary circuit open (proven
	// pre-submission reroute context), every secondary gate must block
	// selection before any submission to either provider.
	cases := []struct {
		name        string
		mutate      func(*config.Config)
		seedFunding bool
		seedMapping bool
		noEvidence  bool
	}{
		{"unverified", func(c *config.Config) { c.RoutingMonnifyVerified = false }, true, true, true},
		{"transfer_disabled", func(c *config.Config) { c.RoutingMonnifyTransferEnabled = false }, true, true, false},
		{"unknown_funding", nil, false, true, false},
		{"insufficient_funding", nil, true, true, false},
		{"unsupported_bank_no_mapping", nil, true, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRoutingHarness(t, func(c *config.Config) {
				c.BreakerFailureThreshold = 1
				if tc.mutate != nil {
					tc.mutate(c)
				}
			})
			if tc.noEvidence {
				// F4: evidence is immutable; revoke by recording a newer
				// failed record for the transfer scope (latest wins).
				h.seedVerificationEvidence("monnify", "production", "transfer_initiation", "failed", nil)
			}
			tripPaystackCircuitBare(t, h, "gate-trip-"+tc.name+"@example.com")
			token, _, userID := h.registerAndLogin("gate-" + tc.name + "@example.com")
			h.setTier(userID, 3)
			benID := h.createBeneficiary(token)
			if tc.seedMapping {
				h.seedMonnifyMapping(benID)
			} else {
				// F2: beneficiary creation now records a verified Monnify
				// mapping automatically; invalidate it to simulate a
				// beneficiary whose Monnify verification failed/absent.
				if _, err := h.db.Pool.Exec(h.ctx, `UPDATE beneficiary_provider_mappings SET status='unverified', verified_at=NULL WHERE beneficiary_id=$1 AND provider='monnify'`, benID); err != nil {
					t.Fatal(err)
				}
			}
			h.seedRoutingFunding("paystack", 1_000_000_000)
			if tc.seedFunding {
				avail := int64(1_000_000_000)
				if tc.name == "insufficient_funding" {
					avail = 100
				}
				h.seedRoutingFunding("monnify", avail)
			}
			h.createRule(token, map[string]any{"name": "Mother", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": benID})
			h.sendDeposit("gate_"+tc.name+"_ref", 20_000_000, "gate-"+tc.name+"@example.com")
			h.recordAndConfirmDeposit(userID, "gate_"+tc.name+"_ref")
			var payoutID string
			for i := 0; i < 30; i++ {
				if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending' ORDER BY created_at LIMIT 1`, userID).Scan(&payoutID); err == nil {
					break
				}
				worked, err := h.runner.RunOnce(h.ctx)
				if err != nil || !worked {
					t.Fatalf("setup job %d: worked=%v err=%v", i, worked, err)
				}
				if i == 29 {
					t.Fatalf("payout not created for gate %s", tc.name)
				}
			}
			pid := uuid.MustParse(payoutID)
			if err := h.app.Payout.ProcessPayout(h.ctx, pid); err == nil {
				t.Fatalf("process: want ErrNoEligibleProvider (gate %s)", tc.name)
			}
			if n := h.monnify.transferCallCount(); n != 0 {
				t.Fatalf("monnify calls = %d, want 0 (gate %s)", n, tc.name)
			}
			if n := h.paystack.transferCallCount(); n != 1 {
				t.Fatalf("paystack calls = %d, want 1 (trip payout only; circuit open)", n)
			}
			if s := h.payoutStatus(payoutID); s != "processing" {
				t.Fatalf("status = %s, want processing (no submission, funds reserved)", s)
			}
			if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
				t.Fatalf("collection = %d, want reserved 10000000", got)
			}
			if n := h.count(`SELECT COUNT(*) FROM routing_decisions WHERE decision='no_provider'`); n < 1 {
				t.Fatalf("expected a no_provider routing decision")
			}
			h.requireLedgerBalanced()
		})
	}
}

func userIDForEmail(t *testing.T, h *harness, email string) string {
	t.Helper()
	var id string
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT id FROM users WHERE email=$1`, email).Scan(&id); err != nil {
		t.Fatalf("user: %v", err)
	}
	return id
}

func TestRoutingConcurrentWorkersSubmitOnce(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, _, payoutID := h.setupRoutingPayout("routing-conc@example.com")
	pid := uuid.MustParse(payoutID)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = h.app.Payout.ProcessPayout(h.ctx, pid)
		}(i)
	}
	wg.Wait()
	total := h.paystack.transferCallCount() + h.monnify.transferCallCount()
	if total != 1 {
		t.Fatalf("total provider submissions = %d, want exactly 1 (paystack=%d monnify=%d)", total, h.paystack.transferCallCount(), h.monnify.transferCallCount())
	}
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status = %s", s)
	}
	if n := h.settleCount(payoutID); n != 1 {
		t.Fatalf("settle count = %d", n)
	}
	h.requireLedgerBalanced()
}

func TestRoutingConcurrentFundingAllocation(t *testing.T) {
	// F3-era version: both payouts reroute PRE-submission (primary circuit
	// open) and race for one shared Monnify funding pool that covers
	// exactly one of them; the loser must not be submitted anywhere.
	h := newRoutingHarness(t, func(c *config.Config) { c.BreakerFailureThreshold = 1 })
	tripPaystackCircuit(t, h, "routing-fundrace-trip@example.com")
	// One user, two payout rules -> two payouts from one deposit, sharing
	// one DB funding pool. Monnify funding covers exactly one payout
	// (10,000,000 of 15,000,000 available).
	email := "routing-fundrace@example.com"
	token, _, _ := h.registerAndLogin(email)
	h.setTier(userIDForEmail(t, h, email), 3)
	ben1 := h.createBeneficiary(token)
	h.seedMonnifyMapping(ben1)
	resp := h.expect("POST", "/v1/beneficiaries", map[string]any{
		"name": "Second", "bank_code": "058", "bank_name": "Test Bank", "account_number": "9876543210",
	}, token, http.StatusCreated)
	ben2 := resp["data"].(map[string]any)["id"].(string)
	h.seedMonnifyMapping(ben2)
	h.seedRoutingFunding("paystack", 1_000_000_000)
	h.seedRoutingFunding("monnify", 15_000_000)
	h.createRule(token, map[string]any{"name": "One", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": ben1, "priority": 10})
	h.createRule(token, map[string]any{"name": "Two", "type": "fixed", "amount_kobo": 10_000_000, "beneficiary_id": ben2, "priority": 20})
	h.sendDeposit("fundrace_ref", 40_000_000, email)
	fundUserID := userIDForEmail(t, h, email)
	h.recordAndConfirmDeposit(fundUserID, "fundrace_ref")
	var payout1, payout2 string
	for i := 0; i < 30; i++ {
		if n := h.count(`SELECT COUNT(*) FROM payouts WHERE user_id=$1 AND status='pending'`, fundUserID); n == 2 {
			break
		}
		worked, err := h.runner.RunOnce(h.ctx)
		if err != nil || !worked {
			t.Fatalf("setup job %d: worked=%v err=%v", i, worked, err)
		}
		if i == 29 {
			t.Fatalf("fundrace payouts not created")
		}
	}
	rows, err := h.db.Pool.Query(h.ctx, `SELECT id FROM payouts WHERE user_id=$1 AND status='pending' ORDER BY created_at`, fundUserID)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) != 2 {
		t.Fatalf("setup payouts = %d, want 2", len(ids))
	}
	payout1, payout2 = ids[0], ids[1]

	p1 := uuid.MustParse(payout1)
	p2 := uuid.MustParse(payout2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = h.app.Payout.ProcessPayout(h.ctx, p1) }()
	go func() { defer wg.Done(); _ = h.app.Payout.ProcessPayout(h.ctx, p2) }()
	wg.Wait()
	if n := h.monnify.transferCallCount(); n != 1 {
		t.Fatalf("monnify calls = %d, want exactly 1 (funding covers one payout)", n)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack calls = %d, want 1 (trip payout only; circuit open)", n)
	}
	s1, s2 := h.payoutStatus(payout1), h.payoutStatus(payout2)
	// Phase 20: the recovery-gate entry read shifts the interleaving, so the
	// loser may remain 'pending' instead of 'processing'. Both mean funds
	// reserved + unsubmitted + retryable; the safety invariants (exactly one
	// submission per provider, one consumed reservation, balanced ledger)
	// are asserted around this check and are unchanged.
	loser := func(s string) bool { return s == "processing" || s == "pending" }
	if !((s1 == "success" && loser(s2)) || (loser(s1) && s2 == "success")) {
		t.Fatalf("statuses = %s/%s, want one success and one reserved-unsubmitted (processing|pending)", s1, s2)
	}
	if n := h.count(`SELECT COUNT(*) FROM provider_funding_reservations WHERE provider='monnify' AND status='consumed'`); n != 1 {
		t.Fatalf("consumed monnify reservations = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

func TestRoutingLateSuccessAfterTerminalFailureNeverResubmits(t *testing.T) {
	// F3: attempt 1 terminally fails; NO failover submission may occur.
	// A late success webhook from the original provider afterwards must
	// not settle, must not trigger any submission, and must be recorded
	// as contradictory evidence for manual reconciliation.
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("routing-late@example.com")
	h.paystack.failNextTransfer()
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed", s)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls = %d, want 0", n)
	}
	var canonical string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT reference FROM payouts WHERE id=$1`, payoutID).Scan(&canonical)
	payload := map[string]any{"event": "transfer.success", "data": map[string]any{"id": 99, "reference": canonical, "status": "success"}}
	h.sendWebhook(payload)
	h.sendWebhook(payload) // duplicate delivery: deduplicated
	h.drainJobs()
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status after late webhook = %s, want failed (never settled from late evidence)", s)
	}
	if n := h.settleCount(payoutID); n != 0 {
		t.Fatalf("settle count = %d, want 0", n)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack calls = %d, want 1 (no resubmission)", n)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls = %d, want 0", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM financial_discrepancies WHERE kind='late_event_after_failover'`); n < 1 {
		t.Fatalf("expected critical late-event discrepancy record")
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want released 20000000 (late success must not re-credit)", got)
	}
	h.requireLedgerBalanced()
}

func TestRoutingPrimaryCircuitOpenPreSubmission(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.BreakerFailureThreshold = 1 })
	// Payout A: dropped response opens the transfer-initiation circuit.
	_, _, payoutA := h.setupRoutingPayout("routing-circuit-a@example.com")
	h.paystack.succeedThenDropNextTransfer()
	h.paystack.dropNextVerifyN(10)
	pa := uuid.MustParse(payoutA)
	if err := h.app.Payout.ProcessPayout(h.ctx, pa); err != nil {
		t.Fatalf("process A: %v", err)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack calls after A = %d, want 1", n)
	}
	// Resolve A via its original provider so setup jobs for B are clean.
	h.paystack.dropNextVerifyN(0)
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET updated_at = now() - interval '3 minutes' WHERE payout_id=$1`, payoutA); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.Payout.ReconcilePayouts(h.ctx, 10); err != nil {
		t.Fatalf("reconcile A: %v", err)
	}
	// Payout B: circuit still open (recovery period not elapsed), so the
	// engine must reroute BEFORE any submission to Paystack.
	_, _, payoutB := h.setupRoutingPayout("routing-circuit-b@example.com")
	pb := uuid.MustParse(payoutB)
	if err := h.app.Payout.ProcessPayout(h.ctx, pb); err != nil {
		t.Fatalf("process B: %v", err)
	}
	if s := h.payoutStatus(payoutB); s != "success" {
		t.Fatalf("B status = %s, want success via monnify", s)
	}
	if n := h.paystack.transferCallCount(); n != 1 {
		t.Fatalf("paystack calls = %d, want still 1 (no submission while circuit open)", n)
	}
	if n := h.monnify.transferCallCount(); n != 1 {
		t.Fatalf("monnify calls = %d, want 1", n)
	}
	// Monnify received an explicit destination and NEVER a Paystack
	// recipient code.
	keys := h.monnify.lastTransferKeys()
	if slices.Contains(keys, "recipient_code") || slices.Contains(keys, "recipientCode") {
		t.Fatalf("monnify payload keys leaked recipient code: %v", keys)
	}
	for _, want := range []string{"destinationAccountNumber", "destinationBankCode", "destinationAccountName", "reference"} {
		if !slices.Contains(keys, want) {
			t.Fatalf("monnify payload missing %s: %v", want, keys)
		}
	}
	var nAttempts int
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT COUNT(*) FROM payment_attempts a JOIN payment_intents i ON i.id=a.intent_id WHERE i.payout_id=$1`, payoutB).Scan(&nAttempts)
	if nAttempts != 1 {
		t.Fatalf("B attempts = %d, want 1 (pre-submission reroute creates no Paystack attempt)", nAttempts)
	}
	if n := h.count(`SELECT COUNT(*) FROM routing_decisions d JOIN payment_intents i ON i.id=d.intent_id
		WHERE i.payout_id=$1 AND d.selected_provider='monnify'`, payoutB); n != 1 {
		t.Fatalf("B monnify routing decisions = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

func TestRoutingCrashAfterSubmissionNeverResubmits(t *testing.T) {
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("routing-crash-after@example.com")
	// Simulate the persisted state after a worker crash post-submission:
	// intent+attempt submitted, provider never received the transfer.
	var uid, ref string
	var amount int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT user_id, reference, amount_kobo FROM payouts WHERE id=$1`, payoutID).Scan(&uid, &ref, &amount); err != nil {
		t.Fatal(err)
	}
	var intentID, attemptID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_intents (user_id, payout_id, kind, state, amount_kobo)
		VALUES ($1,$2,'payout','submitted',$3) RETURNING id`, uid, payoutID, amount).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_attempts (intent_id, attempt_no, provider, provider_reference, state)
		VALUES ($1,1,'paystack',$2,'submitted') RETURNING id`, intentID, ref).Scan(&attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET provider='paystack', provider_reference=$2, current_attempt_id=$3 WHERE id=$1`, intentID, ref, attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payouts SET status='processing' WHERE id=$1`, payoutID); err != nil {
		t.Fatal(err)
	}
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process after crash: %v", err)
	}
	// Provider has no record: verification fails, nothing is resubmitted
	// and nothing fails over. Funds stay reserved.
	if n := h.paystack.transferCallCount() + h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("provider submissions after crash = %d, want 0", n)
	}
	var state string
	_ = h.db.Pool.QueryRow(h.ctx, `SELECT state FROM payment_intents WHERE id=$1`, intentID).Scan(&state)
	if state != "submitted" {
		t.Fatalf("intent state = %s, want submitted (unresolved, attached to paystack)", state)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d, want reserved 10000000", got)
	}
	h.requireLedgerBalanced()
}

func TestRoutingResumeAfterTerminalFailureNeverResubmits(t *testing.T) {
	// F3: restart with attempt 1 authoritatively terminally failed and no
	// second attempt. The resumed processing must NOT submit to any
	// provider (post-submission failover is disabled); the payout fails
	// through the single-provider path with funds released exactly once.
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("routing-resume-term@example.com")
	var uid, ref string
	var amount int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT user_id, reference, amount_kobo FROM payouts WHERE id=$1`, payoutID).Scan(&uid, &ref, &amount); err != nil {
		t.Fatal(err)
	}
	var intentID, attemptID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_intents (user_id, payout_id, kind, state, amount_kobo, provider, provider_reference, last_error)
		VALUES ($1,$2,'payout','failed',$3,'paystack',$4,'terminal_failure') RETURNING id`, uid, payoutID, amount, ref).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	ec := "terminal_failure"
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_attempts (intent_id, attempt_no, provider, provider_reference, state, error_class, outcome_classification)
		VALUES ($1,1,'paystack',$2,'failed',$3,'terminal_failure') RETURNING id`, intentID, ref, ec).Scan(&attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET current_attempt_id=$2 WHERE id=$1`, intentID, attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payouts SET status='processing' WHERE id=$1`, payoutID); err != nil {
		t.Fatal(err)
	}
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("resume process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "failed" {
		t.Fatalf("status = %s, want failed (terminal resume must not fail over)", s)
	}
	if n := h.paystack.transferCallCount(); n != 0 {
		t.Fatalf("paystack calls = %d, want 0", n)
	}
	if n := h.monnify.transferCallCount(); n != 0 {
		t.Fatalf("monnify calls = %d, want 0 (no post-submission failover)", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 20_000_000 {
		t.Fatalf("collection = %d, want released 20000000", got)
	}
	if n := h.settleCount(payoutID); n != 0 {
		t.Fatalf("settle count = %d, want 0", n)
	}
	h.requireLedgerBalanced()
}

func TestRoutingResumeAfterPreSubmissionRejectionFailsOver(t *testing.T) {
	// The ONLY automatic cross-provider path that remains: attempt 1 was
	// rejected BEFORE submission (e.g. local circuit refusal) and the
	// worker died before rerouting. On resume, routing may select the
	// secondary provider; the primary must receive no submission.
	h := newRoutingHarness(t, nil)
	_, userID, payoutID := h.setupRoutingPayout("routing-resume-pre@example.com")
	var uid, ref string
	var amount int64
	if err := h.db.Pool.QueryRow(h.ctx, `SELECT user_id, reference, amount_kobo FROM payouts WHERE id=$1`, payoutID).Scan(&uid, &ref, &amount); err != nil {
		t.Fatal(err)
	}
	var intentID, attemptID string
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_intents (user_id, payout_id, kind, state, amount_kobo)
		VALUES ($1,$2,'payout','created',$3) RETURNING id`, uid, payoutID, amount).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Pool.QueryRow(h.ctx, `INSERT INTO payment_attempts (intent_id, attempt_no, provider, provider_reference, state, error_class, outcome_classification)
		VALUES ($1,1,'paystack',$2,'rejected_before_submission','circuit_open','pre_submission_rejected') RETURNING id`, intentID, ref).Scan(&attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payment_intents SET current_attempt_id=$2 WHERE id=$1`, intentID, attemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE payouts SET status='processing' WHERE id=$1`, payoutID); err != nil {
		t.Fatal(err)
	}
	pid := uuid.MustParse(payoutID)
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("resume process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status = %s, want success via pre-submission failover", s)
	}
	if n := h.paystack.transferCallCount(); n != 0 {
		t.Fatalf("paystack calls = %d, want 0 (attempt 1 never submitted)", n)
	}
	if n := h.monnify.transferCallCount(); n != 1 {
		t.Fatalf("monnify calls = %d, want 1", n)
	}
	if got := h.walletBalance(userID, "collection"); got != 10_000_000 {
		t.Fatalf("collection = %d, want settled 10000000", got)
	}
	if n := h.settleCount(payoutID); n != 1 {
		t.Fatalf("settle count = %d, want 1", n)
	}
	h.requireLedgerBalanced()
}

func TestRoutingAdminEndpoints(t *testing.T) {
	h := newRoutingHarness(t, func(c *config.Config) { c.BreakerFailureThreshold = 1 })
	tripPaystackCircuit(t, h, "routing-admin-trip@example.com")
	_, userID, payoutID := h.setupRoutingPayout("routing-admin@example.com")
	pid := uuid.MustParse(payoutID)
	// Pre-submission reroute to Monnify (primary circuit open) so a
	// failover decision exists for the admin endpoints below — the only
	// automatic cross-provider path permitted after F3.
	if err := h.app.Payout.ProcessPayout(h.ctx, pid); err != nil {
		t.Fatalf("process: %v", err)
	}
	if s := h.payoutStatus(payoutID); s != "success" {
		t.Fatalf("status = %s, want success via pre-submission reroute", s)
	}
	// Non-admin is forbidden.
	status, _, _ := h.do("GET", "/v1/admin/routing/status", nil, mustLogin(t, h, "routing-admin@example.com"), nil)
	if status != http.StatusForbidden {
		t.Fatalf("non-admin routing status = %d, want 403", status)
	}
	// Promote to admin.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	token := mustLogin(t, h, "routing-admin@example.com")
	status, resp, _ := h.do("GET", "/v1/admin/routing/status", nil, token, nil)
	if status != http.StatusOK {
		t.Fatalf("admin routing status = %d resp=%v", status, resp)
	}
	status, resp, _ = h.do("GET", "/v1/admin/routing/failovers", nil, token, nil)
	if status != http.StatusOK {
		t.Fatalf("failovers = %d", status)
	}
	data, _ := resp["data"].([]any)
	if len(data) < 1 {
		t.Fatalf("failovers data = %v", resp)
	}
	status, _, _ = h.do("GET", "/v1/admin/routing/unresolved", nil, token, nil)
	if status != http.StatusOK {
		t.Fatalf("unresolved = %d", status)
	}
	// Disable Monnify: recorded, and status reflects admin_disabled.
	status, resp, _ = h.do("POST", "/v1/admin/routing/providers/monnify/disable", map[string]any{"reason": "test freeze"}, token, nil)
	if status != http.StatusOK {
		t.Fatalf("disable = %d resp=%v", status, resp)
	}
	status, resp, _ = h.do("GET", "/v1/admin/routing/status", nil, token, nil)
	if status != http.StatusOK || !strings.Contains(routingMustJSON(resp), `"admin_disabled":true`) {
		t.Fatalf("status after disable = %d %v", status, resp)
	}
	// Re-enable does not verify (still gated by the other conditions).
	enableIntent := h.p14ApproveFor(t, token, "routing.enable", "monnify", "routing-enable-1")
	status, _, _ = h.do("POST", "/v1/admin/routing/providers/monnify/enable", map[string]any{"approval_intent_id": enableIntent}, token, nil)
	if status != http.StatusOK {
		t.Fatalf("enable = %d", status)
	}
}

func mustLogin(t *testing.T, h *harness, email string) string {
	t.Helper()
	token, _ := h.login(email)
	return token
}

func routingMustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
