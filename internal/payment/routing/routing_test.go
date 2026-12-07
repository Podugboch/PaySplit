package routing_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payment/routing"
)

func now0() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }

func fundingOK(at time.Time, avail int64) routing.FundingSnapshot {
	return routing.FundingSnapshot{Known: true, ProviderVerified: true, AvailableKobo: avail, Currency: "NGN", VerifiedAt: &at}
}

func primaryDesc() routing.Descriptor {
	return routing.Descriptor{
		Name: "paystack", Priority: 0, Registered: true, Configured: true, Enabled: true,
		TransferEnabled: true, Verified: true, Health: routing.HealthHealthy, BreakerState: routing.BreakerClosed,
		Capabilities: gateway.Capabilities{gateway.CapTransferInitiation: true},
		Currencies:   []string{"NGN"}, BeneficiaryMode: routing.ModeRecipientCode, AuthorizationSatisfied: true,
	}
}

func secondaryDesc() routing.Descriptor {
	return routing.Descriptor{
		Name: "monnify", Priority: 100, Registered: true, Configured: true, Enabled: true,
		TransferEnabled: true, Verified: true, Health: routing.HealthHealthy, BreakerState: routing.BreakerClosed,
		Capabilities: gateway.Capabilities{gateway.CapTransferInitiation: true},
		Currencies:   []string{"NGN"}, BeneficiaryMode: routing.ModeExplicitDestination, AuthorizationSatisfied: true,
		Funding: fundingOK(now0(), 100_000_000),
	}
}

func baseReq() routing.Request {
	return routing.Request{
		IntentID: "intent-1", Operation: gateway.CapTransferInitiation, AmountKobo: 1_000_000,
		Currency: "NGN", BankCode: "058", PrimaryProvider: "paystack", OriginalProvider: "paystack",
		HasRecipientCode: true, RecipientProvider: "paystack", HasExplicitDestination: true,
		VerifiedBankFor: map[string]bool{"monnify": true, "paystack": true},
	}
}

func engine() *routing.Engine {
	return routing.NewEngine(routing.Config{
		Enabled: true, PrimaryProvider: "paystack", SecondaryProvider: "monnify",
		SecondaryPriority: 100, MaxFailoverAttempts: 1, FundingFreshness: 10 * time.Minute,
		RecoveryStablePeriod: 2 * time.Minute,
	}).WithNow(now0)
}

func reasons(dec routing.Decision, provider string) []string {
	for _, e := range dec.Evaluations {
		if e.Provider == provider {
			return e.Reasons
		}
	}
	return nil
}

func hasReason(dec routing.Decision, provider, code string) bool {
	for _, r := range reasons(dec, provider) {
		if r == code {
			return true
		}
	}
	return false
}

func TestPrimaryHealthySelected(t *testing.T) {
	dec := engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{primaryDesc(), secondaryDesc()})
	if dec.SelectedProvider != "paystack" || dec.IsFailover {
		t.Fatalf("decision = %+v", dec)
	}
}

func TestPrimaryCircuitOpenSelectsSecondaryPreSubmission(t *testing.T) {
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	dec := engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "monnify" {
		t.Fatalf("selected = %q reasons=%v", dec.SelectedProvider, reasons(dec, "paystack"))
	}
	if !hasReason(dec, "paystack", routing.ReasonCircuitOpen) {
		t.Fatalf("paystack reasons = %v", reasons(dec, "paystack"))
	}
	if dec.Reason != "secondary_selected_pre_submission" {
		t.Fatalf("reason = %q", dec.Reason)
	}
}

func TestSecondaryGates(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(d *routing.Descriptor)
		code   string
	}{
		{"disabled", func(d *routing.Descriptor) { d.Enabled = false }, routing.ReasonProviderDisabled},
		{"transfer_disabled", func(d *routing.Descriptor) { d.TransferEnabled = false }, routing.ReasonTransferDisabled},
		{"admin_disabled", func(d *routing.Descriptor) { d.AdminDisabled = true }, routing.ReasonAdminDisabled},
		{"unverified", func(d *routing.Descriptor) { d.Verified = false }, routing.ReasonUnverified},
		{"unconfigured", func(d *routing.Descriptor) { d.Configured = false }, routing.ReasonNotConfigured},
		{"unregistered", func(d *routing.Descriptor) { d.Registered = false }, routing.ReasonNotRegistered},
		{"health_unavailable", func(d *routing.Descriptor) { d.Health = routing.HealthUnavailable }, routing.ReasonHealthUnavailable},
		{"health_unknown", func(d *routing.Descriptor) { d.Health = routing.HealthUnknown }, routing.ReasonHealthUnknown},
		{"circuit_open", func(d *routing.Descriptor) { d.BreakerState = routing.BreakerOpen }, routing.ReasonCircuitOpen},
		{"no_capability", func(d *routing.Descriptor) { d.Capabilities = gateway.Capabilities{} }, routing.ReasonMissingCapability},
		{"funding_unknown", func(d *routing.Descriptor) { d.Funding = routing.FundingSnapshot{} }, routing.ReasonFundingUnknown},
		{"funding_insufficient", func(d *routing.Descriptor) { d.Funding = fundingOK(now0(), 10) }, routing.ReasonFundingInsufficient},
		{"funding_stale", func(d *routing.Descriptor) {
			stale := now0().Add(-time.Hour)
			d.Funding = fundingOK(stale, 100_000_000)
		}, routing.ReasonFundingStale},
		{"amount_above_max", func(d *routing.Descriptor) { d.MaxAmountKobo = 100 }, routing.ReasonAmountOutOfRange},
		{"authorization", func(d *routing.Descriptor) { d.RequiresAuthorization = true; d.AuthorizationSatisfied = false }, routing.ReasonAuthorizationRequired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := primaryDesc()
			p.BreakerState = routing.BreakerOpen // force failover evaluation
			s := secondaryDesc()
			tc.mutate(&s)
			dec := engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, s})
			if dec.SelectedProvider != "" {
				t.Fatalf("selected = %q, want none; monnify reasons=%v", dec.SelectedProvider, reasons(dec, "monnify"))
			}
			if !hasReason(dec, "monnify", tc.code) {
				t.Fatalf("monnify reasons = %v, want %q", reasons(dec, "monnify"), tc.code)
			}
		})
	}
}

func TestUnsupportedCurrencyAndBank(t *testing.T) {
	// Currency.
	req := baseReq()
	req.Currency = "USD"
	dec := engine().Evaluate(context.Background(), req, []routing.Descriptor{primaryDesc(), secondaryDesc()})
	if dec.SelectedProvider != "" || !hasReason(dec, "paystack", routing.ReasonUnsupportedCurrency) {
		t.Fatalf("currency decision = %+v", dec)
	}
	// Bank: Monnify without a verified mapping is ineligible even if the
	// bank code looks plausible - no bank list is invented.
	req = baseReq()
	req.VerifiedBankFor = map[string]bool{}
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	dec = engine().Evaluate(context.Background(), req, []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "" || !hasReason(dec, "monnify", routing.ReasonBankUnverified) {
		t.Fatalf("bank decision = %+v monnify=%v", dec, reasons(dec, "monnify"))
	}
	// Bank: known set that excludes the destination bank.
	s := secondaryDesc()
	s.BankSupportKnown = true
	s.SupportedBanks = []string{"011"}
	reqKnown := baseReq()
	reqKnown.VerifiedBankFor = map[string]bool{}
	dec = engine().Evaluate(context.Background(), reqKnown, []routing.Descriptor{p, s})
	if dec.SelectedProvider != "" || !hasReason(dec, "monnify", routing.ReasonUnsupportedBank) {
		t.Fatalf("known-bank decision = %+v monnify=%v", dec, reasons(dec, "monnify"))
	}
}

func TestBothUnavailableSelectsNone(t *testing.T) {
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	s := secondaryDesc()
	s.BreakerState = routing.BreakerOpen
	dec := engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, s})
	if dec.SelectedProvider != "" || dec.Reason != "no_eligible_provider" {
		t.Fatalf("decision = %+v", dec)
	}
}

func TestFailoverPolicyMatrix(t *testing.T) {
	denied := []routing.AttemptOutcome{
		{State: "unknown", ErrorKind: string(gateway.ErrTimeout)},
		{State: "unknown", ErrorKind: string(gateway.ErrAmbiguous)},
		{State: "submitted", ErrorKind: string(gateway.ErrUnavailable)},
		{State: "processing", TransferStatus: "processing"},
		{State: "processing", TransferStatus: "processing", RawStatus: "PENDING_AUTHORIZATION"},
		{State: "processing", TransferStatus: "pending", RawStatus: "awaiting settlement"},
		{State: "succeeded", TransferStatus: "success"},
		{State: "reversed", TransferStatus: "reversed"},
		{State: "failed", ErrorKind: string(gateway.ErrTerminal), Contradictory: true},
		{State: "unknown"},
		// Post-submission terminal outcomes NEVER authorize automatic
		// cross-provider resubmission (F3): no provider guarantee in
		// evidence establishes that a failed/rejected transfer cannot
		// subsequently execute.
		{State: "failed", ErrorKind: string(gateway.ErrInvalidRequest)},
		{State: "failed", ErrorKind: string(gateway.ErrInsufficientFunding)},
		{State: "failed", ErrorKind: string(gateway.ErrAuthentication)},
		{State: "failed", TransferStatus: "failed"},
		{State: "failed", ErrorKind: string(gateway.ErrTerminal)},
	}
	for i, o := range denied {
		if ok, why := routing.FailoverAllowed(o); ok {
			t.Fatalf("case %d allowed (%s): %+v", i, why, o)
		}
	}
	allowed := []routing.AttemptOutcome{
		{State: "rejected_before_submission", PreSubmission: true},
		{ErrorKind: string(gateway.ErrCircuitOpen)},
	}
	for i, o := range allowed {
		if ok, _ := routing.FailoverAllowed(o); !ok {
			t.Fatalf("case %d denied: %+v class=%s", i, o, routing.ClassifyOutcome(o))
		}
	}
	// MFA pending authorization is its own class and always denied.
	if c := routing.ClassifyOutcome(routing.AttemptOutcome{TransferStatus: "processing", RawStatus: "PENDING_AUTHORIZATION"}); c != routing.FailureAwaitingAuthorization {
		t.Fatalf("mfa class = %s", c)
	}
}

func TestFailoverDeniedForAmbiguousPreviousOutcome(t *testing.T) {
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	req := baseReq()
	req.PreviousAttemptCount = 1
	req.PreviousOutcome = &routing.AttemptOutcome{State: "unknown", ErrorKind: string(gateway.ErrTimeout)}
	dec := engine().Evaluate(context.Background(), req, []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "" || !strings.Contains(dec.Reason, "failover_not_allowed") {
		t.Fatalf("decision = %+v", dec)
	}
}

func TestTerminalFailureNeverFailsOverAndPreSubmissionMaxAttempts(t *testing.T) {
	p := primaryDesc()
	// A post-submission terminal failure must NEVER select a second
	// provider automatically (F3), however authoritative it looks.
	req := baseReq()
	req.PreviousAttemptCount = 1
	req.FailoverContext = true
	req.PreviousOutcome = &routing.AttemptOutcome{State: "failed", TransferStatus: "failed"}
	dec := engine().Evaluate(context.Background(), req, []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "" || !strings.Contains(dec.Reason, "failover_not_allowed") {
		t.Fatalf("terminal decision = %+v, want no selection", dec)
	}
	if c := dec.FailureClassification; c != routing.FailureTerminal {
		t.Fatalf("terminal classification = %s, want %s (audit class preserved)", c, routing.FailureTerminal)
	}
	// A proven pre-submission rejection DOES fail over within budget.
	req.PreviousOutcome = &routing.AttemptOutcome{State: "rejected_before_submission", PreSubmission: true}
	dec = engine().Evaluate(context.Background(), req, []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "monnify" || !dec.IsFailover {
		t.Fatalf("pre-submission decision = %+v", dec)
	}
	// Second failover exceeds max=1.
	req.PreviousAttemptCount = 2
	dec = engine().Evaluate(context.Background(), req, []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "" || dec.Reason != "max_failover_attempts_exceeded" {
		t.Fatalf("max decision = %+v", dec)
	}
}

func TestExistingAttemptNeverMoved(t *testing.T) {
	req := baseReq()
	req.ExistingProvider = "paystack"
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	dec := engine().Evaluate(context.Background(), req, []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "paystack" || dec.Reason != "existing_attempt_owned" {
		t.Fatalf("decision = %+v", dec)
	}
}

func TestPrimaryUnknownFundingAllowedButSecondaryBlocked(t *testing.T) {
	// Primary with unknown funding: allowed (provider-side rejection is
	// authoritative if it cannot pay). Secondary unknown: blocked.
	dec := engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{primaryDesc(), secondaryDesc()})
	if dec.SelectedProvider != "paystack" {
		t.Fatalf("primary unknown funding decision = %+v", dec)
	}
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	s := secondaryDesc()
	s.Funding = routing.FundingSnapshot{}
	dec = engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, s})
	if dec.SelectedProvider != "" {
		t.Fatalf("secondary unknown funding selected: %+v", dec)
	}
	// Known-but-stale now blocks the PRIMARY as well (F7 policy): a
	// snapshot exists but is older than the freshness TTL.
	staleP := primaryDesc()
	staleAt := now0().Add(-time.Hour)
	staleP.Funding = fundingOK(staleAt, 100_000_000)
	dec = engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{staleP, secondaryDesc()})
	if dec.SelectedProvider != "monnify" || !hasReason(dec, "paystack", routing.ReasonFundingStale) {
		t.Fatalf("primary stale funding decision = %+v, want monnify reroute with paystack funding_stale", dec)
	}
	// Known fresh+sufficient primary remains selected.
	dec = engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{primaryDesc(), secondaryDesc()})
	if dec.SelectedProvider != "paystack" {
		t.Fatalf("primary fresh decision = %+v", dec)
	}
}

func TestManualFundingCannotAuthorizeFailover(t *testing.T) {
	// Known, fresh, sufficient — but operator-entered, not provider-retrieved.
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	s := secondaryDesc()
	s.Funding = routing.FundingSnapshot{Known: true, ProviderVerified: false,
		AvailableKobo: 1_000_000_000, Currency: "NGN", VerifiedAt: ptrTime(now0())}
	dec := engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, s})
	if dec.SelectedProvider != "" || !hasReason(dec, "monnify", routing.ReasonFundingUnverifiedSource) {
		t.Fatalf("manual funding authorized failover: %+v", dec)
	}
}

func ptrTime(at time.Time) *time.Time { return &at }

func TestFundingFeeBufferReservedMath(t *testing.T) {
	snap := fundingOK(now0(), 1_000_100)
	snap.FeeKobo = 50
	snap.MinBufferKobo = 100
	snap.ReservedKobo = 999_900 // available-reserved=200 < 1000+50+100
	if _, blocking := routing.CheckFunding(snap, 1000, "NGN", now0(), 10*time.Minute, true); !blocking {
		t.Fatal("expected insufficient with fee+buffer+reserved")
	}
	snap.ReservedKobo = 0
	snap.AvailableKobo = 1_000_000
	if d, blocking := routing.CheckFunding(snap, 999_800, "NGN", now0(), 10*time.Minute, true); blocking {
		t.Fatalf("expected sufficient, got %s", d)
	}
	// Fee alone can tip an exactly-funded transfer into insufficient.
	snap.AvailableKobo = 999_800
	if _, blocking := routing.CheckFunding(snap, 999_800, "NGN", now0(), 10*time.Minute, true); !blocking {
		t.Fatal("expected fee to make it insufficient")
	}
}

func TestBeneficiaryModesNeverCrossProviders(t *testing.T) {
	ben := routing.Beneficiary{AccountNumber: "0123456789", BankCode: "058", AccountName: "JANE DOE",
		RecipientCode: "RCP_paystack_1", RecipientProvider: "paystack"}
	// Monnify (explicit): recipient code is never copied.
	rc, dest, err := routing.PrepareDestination("monnify", routing.ModeExplicitDestination, ben)
	if err != nil || rc != "" || dest == nil || dest.AccountNumber != ben.AccountNumber {
		t.Fatalf("monnify dest rc=%q dest=%+v err=%v", rc, dest, err)
	}
	// Paystack (recipient): uses its own code.
	rc, dest, err = routing.PrepareDestination("paystack", routing.ModeRecipientCode, ben)
	if err != nil || rc != "RCP_paystack_1" || dest != nil {
		t.Fatalf("paystack dest rc=%q dest=%+v err=%v", rc, dest, err)
	}
	// Paystack code presented to Monnify-shaped recipient mode: rejected.
	ben2 := ben
	ben2.RecipientProvider = "monnify"
	if _, _, err := routing.PrepareDestination("paystack", routing.ModeRecipientCode, ben2); !errors.Is(err, routing.ErrBeneficiaryIncompatible) {
		t.Fatalf("cross-provider recipient accepted: %v", err)
	}
	// Engine-level: paystack-only recipient cannot satisfy Monnify mode.
	p := primaryDesc()
	p.BreakerState = routing.BreakerOpen
	req := baseReq()
	req.HasExplicitDestination = false
	dec := engine().Evaluate(context.Background(), req, []routing.Descriptor{p, secondaryDesc()})
	if dec.SelectedProvider != "" || !hasReason(dec, "monnify", routing.ReasonBeneficiaryIncompatible) {
		t.Fatalf("engine beneficiary decision = %+v monnify=%v", dec, reasons(dec, "monnify"))
	}
}

func TestFailbackHysteresis(t *testing.T) {
	clock := now0()
	e := routing.NewEngine(routing.Config{
		Enabled: true, PrimaryProvider: "paystack", SecondaryProvider: "monnify",
		MaxFailoverAttempts: 1, FundingFreshness: 10 * time.Minute, RecoveryStablePeriod: 2 * time.Minute,
	}).WithNow(func() time.Time { return clock })

	// Outage: primary open -> secondary selected, primary marked skipped.
	pOpen := primaryDesc()
	pOpen.BreakerState = routing.BreakerOpen
	dec := e.Evaluate(context.Background(), baseReq(), []routing.Descriptor{pOpen, secondaryDesc()})
	if dec.SelectedProvider != "monnify" {
		t.Fatalf("outage decision = %+v", dec)
	}
	// Primary just recovered (closed+healthy) but stable period not yet
	// observed: new intents stay on secondary (no flapping).
	dec = e.Evaluate(context.Background(), baseReq(), []routing.Descriptor{primaryDesc(), secondaryDesc()})
	if dec.SelectedProvider != "monnify" {
		t.Fatalf("immediate failback selected = %q (%+v)", dec.SelectedProvider, dec)
	}
	// After the stable period of continuous healthy observations, new
	// intents fail back to the primary. Funding snapshot ages with the
	// same injected clock, so refresh it.
	clock = clock.Add(3 * time.Minute)
	s := secondaryDesc()
	s.Funding = fundingOK(clock, 100_000_000)
	dec = e.Evaluate(context.Background(), baseReq(), []routing.Descriptor{primaryDesc(), s})
	if dec.SelectedProvider != "paystack" {
		t.Fatalf("stable failback selected = %q reason=%q", dec.SelectedProvider, dec.Reason)
	}
}

func TestConcurrentEvaluateAndFundingBookAllocation(t *testing.T) {
	// Concurrent evaluation is race-free and deterministic.
	e := engine()
	var wg sync.WaitGroup
	results := make([]string, 32)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := primaryDesc()
			p.BreakerState = routing.BreakerOpen
			results[i] = e.Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, secondaryDesc()}).SelectedProvider
		}(i)
	}
	wg.Wait()
	for _, r := range results {
		if r != "monnify" {
			t.Fatalf("concurrent selection = %q", r)
		}
	}
	// Funding book: balance covers exactly 3 transfers of 100 (fee 0).
	book := routing.NewFundingBook()
	book.SetSnapshot("monnify", fundingOK(now0(), 300))
	var okCount int
	var mu sync.Mutex
	var wg2 sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg2.Add(1)
		go func(i int) {
			defer wg2.Done()
			if err := book.Reserve("monnify", "intent-"+string(rune('a'+i)), 100, now0(), 10*time.Minute); err == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}(i)
	}
	wg2.Wait()
	if okCount != 3 {
		t.Fatalf("funding book successes = %d, want 3", okCount)
	}
	// Duplicate reservation for the same intent is refused.
	book2 := routing.NewFundingBook()
	book2.SetSnapshot("monnify", fundingOK(now0(), 1_000_000))
	if err := book2.Reserve("monnify", "same", 100, now0(), 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := book2.Reserve("monnify", "same", 100, now0(), 10*time.Minute); err == nil {
		t.Fatal("duplicate reservation accepted")
	}
}

func TestDecisionContainsNoAccountData(t *testing.T) {
	dec := engine().Evaluate(context.Background(), baseReq(), []routing.Descriptor{primaryDesc(), secondaryDesc()})
	raw, _ := json.Marshal(dec)
	if strings.Contains(string(raw), "0123456789") {
		t.Fatalf("decision leaked account data: %s", raw)
	}
}

func TestSandboxOnlyGate(t *testing.T) {
	e := routing.NewEngine(routing.Config{
		Enabled: true, PrimaryProvider: "paystack", SecondaryProvider: "monnify",
		MaxFailoverAttempts: 1, FundingFreshness: 10 * time.Minute, SandboxOnly: true,
	}).WithNow(now0)
	p := primaryDesc() // not sandbox
	p.BreakerState = routing.BreakerOpen
	s := secondaryDesc()
	s.IsSandbox = true
	dec := e.Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, s})
	if dec.SelectedProvider != "monnify" {
		t.Fatalf("sandbox-only decision = %+v", dec)
	}
	s.IsSandbox = false
	dec = e.Evaluate(context.Background(), baseReq(), []routing.Descriptor{p, s})
	if dec.SelectedProvider != "" || !hasReason(dec, "monnify", routing.ReasonSandboxOnlyViolation) {
		t.Fatalf("sandbox violation decision = %+v", dec)
	}
}
