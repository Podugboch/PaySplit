package payout

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/beneficiary"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/payment/routing"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// routerEnabled reports whether Phase 6 routing governs this service.
// Failover is off unless app wiring explicitly enables it; the legacy
// single-provider path otherwise runs unchanged.
func (s *Service) routerEnabled() bool {
	return s.router != nil && s.router.Config().Enabled && s.routingRepo != nil && s.routeDescriptors != nil
}

// transferServiceFor resolves the transfer service that owns a provider.
// Submitted attempts are only ever verified through their owning provider.
func (s *Service) transferServiceFor(provider string) (gateway.TransferService, bool) {
	if provider != "" && s.providers != nil {
		if svc, ok := s.providers[provider]; ok && svc != nil {
			return svc, true
		}
	}
	if (provider == "" || provider == s.defaultProvider) && s.provider != nil {
		return s.provider, true
	}
	if len(s.providers) == 0 && s.provider != nil && (provider == "" || provider == s.defaultProvider) {
		return s.provider, true
	}
	return nil, false
}

type routeAttemptResult struct {
	attempt           *PaymentAttempt
	provider          string
	mode              string
	ben               routing.Beneficiary
	existing          *PaymentIntent // owned already-submitted intent: reconcile only
	noProv            bool
	terminal          bool
	derivedTerminal   bool // previous outcome derived from a historical terminal attempt
	contradictory     bool // contradictory evidence blocks any automatic submission
	intentFailed      bool // intent was in failed state at evaluation (not reset by an explicit retry)
	blockedSubmission bool // Phase 16 submission reassessment blocked; payout failed in-tx, no provider call
}

// processPayoutRouted is the Phase 6 payout path. It preserves every
// Phase 1-5 invariant: the attempt (and routing decision + funding
// reservation) are persisted before the network call, ambiguous outcomes
// stay unknown with funds reserved, and automatic cross-provider failover
// happens ONLY on proven pre-submission rejection. A post-submission
// terminal failure never resubmits the obligation to another provider; it
// fails the payout through the single-provider path.
func (s *Service) processPayoutRouted(ctx context.Context, payoutID uuid.UUID, manualRetry bool) error {
	var prevOutcome *routing.AttemptOutcome
	for iter := 0; iter <= 4; iter++ {
		res, err := s.routeAndCreateAttempt(ctx, payoutID, prevOutcome, manualRetry)
		if err != nil {
			return err
		}
		if res.terminal {
			return nil
		}
		if res.blockedSubmission {
			return nil // failed closed in-tx; never submit
		}
		if res.existing != nil {
			return s.reconcileIntent(ctx, res.existing)
		}
		if res.noProv {
			if res.contradictory || (prevOutcome != nil && prevOutcome.Contradictory) {
				// Contradictory financial evidence: never submit anywhere
				// and never release funds automatically. The job retries
				// later; resolution is an administrator action.
				return ErrNoEligibleProvider
			}
			terminalPrev := res.derivedTerminal
			if prevOutcome != nil {
				// Pre-submission rejections never release funds: the job is
				// retried when provider conditions change.
				if routing.ClassifyOutcome(*prevOutcome) == routing.FailurePreSubmissionRejected {
					return ErrNoEligibleProvider
				}
				terminalPrev = true
			}
			if terminalPrev {
				if !res.intentFailed && prevOutcome == nil {
					// The intent was reset to created by an explicit user
					// retry (ResetIntentForRetry) whose own manual_retry
					// job is queued separately. This stale automatic job
					// must not fail the payout underneath it: leave the
					// funds reserved, complete as a no-op, and let the
					// retry job proceed.
					return nil
				}
				// A previous attempt is authoritatively terminal and no
				// safe failover target exists: fall back to the Phase 5
				// outcome (release reservation, mark payout failed).
				s.log.Warn("routing: no eligible failover provider; failing payout payout_id=" + payoutID.String())
				return s.failPayout(ctx, payoutID, "The transfer provider rejected the request and no safe alternative provider is available.", "worker")
			}
			return ErrNoEligibleProvider
		}
		attempt := res.attempt
		svc, ok := s.transferServiceFor(res.provider)
		if !ok || svc == nil {
			// Decision said a provider exists but no service is wired.
			// Nothing was submitted (service lookup is local): treat as
			// pre-submission rejection and let the loop re-evaluate.
			if err := s.markPreSubmissionRejected(ctx, attempt.ID, res.provider, "provider_unavailable"); err != nil {
				return err
			}
			prevOutcome = &routing.AttemptOutcome{State: "rejected_before_submission", PreSubmission: true}
			continue
		}
		recipientCode, dest, derr := routing.PrepareDestination(res.provider, res.mode, res.ben)
		if derr != nil {
			// Beneficiary incompatible with the selected provider. This is
			// discovered locally, before any submission to that provider.
			if err := s.markPreSubmissionRejected(ctx, attempt.ID, res.provider, string(gateway.ErrUnsupported)); err != nil {
				return err
			}
			prevOutcome = &routing.AttemptOutcome{State: "rejected_before_submission", PreSubmission: true, ErrorKind: string(gateway.ErrUnsupported)}
			continue
		}
		outcome, handled, ferr := s.submitRoutedTransfer(ctx, payoutID, res, svc, recipientCode, dest)
		if ferr != nil {
			return ferr
		}
		if handled {
			return nil
		}
		prevOutcome = outcome
	}
	return ErrNoEligibleProvider
}

// submitRoutedTransfer performs exactly one provider submission for an
// already-persisted routed attempt and applies the Phase 6 outcome policy.
// handled=true means processing is complete for this invocation.
func (s *Service) submitRoutedTransfer(ctx context.Context, payoutID uuid.UUID, res routeAttemptResult, svc gateway.TransferService, recipientCode string, dest *gateway.TransferDestination) (*routing.AttemptOutcome, bool, error) {
	attempt := res.attempt
	p, err := s.repo.GetByID(ctx, s.db.Pool, payoutID)
	if err != nil {
		return nil, true, err
	}
	// Phase 18: re-validate durable worker authority immediately
	// before the external submission (short tx, nothing held across
	// the HTTP call). A stale worker never submits; the persisted
	// attempt remains for same-provider reconciliation.
	if ferr := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.fenceTarget(ctx, tx, "payout", payoutID); err != nil {
			return err
		}
		// Phase 20 quarantine at the routed submission boundary
		// (final acceptance §D: boundary advisory lock in-tx, not a
		// pool read — this fence commit is the submission point).
		return s.requireRecoveryClearedTx(ctx, tx)
	}); ferr != nil {
		return nil, true, ferr
	}
	transfer, terr := svc.InitiateTransfer(ctx, gateway.TransferRequest{
		RecipientCode: recipientCode, AmountKobo: p.AmountKobo,
		Reason: "PaySplit transfer " + p.Reference, Reference: attempt.ProviderReference, Destination: dest,
	})
	if terr != nil && gateway.IsPreSubmission(terr) {
		// Local rejection (e.g. open circuit): provably no submission.
		if err := s.markPreSubmissionRejected(ctx, attempt.ID, res.provider, providerErrorSummary(terr)); err != nil {
			return nil, true, err
		}
		return &routing.AttemptOutcome{State: "rejected_before_submission", PreSubmission: true, ErrorKind: providerErrorSummary(terr)}, false, nil
	}
	if terr != nil && isAmbiguousProviderError(terr) {
		if t, verr := svc.VerifyTransfer(ctx, attempt.ProviderReference); verr == nil && t != nil {
			transfer, terr = t, nil
		} else {
			// Ambiguous: stay with the original provider, funds reserved.
			intent, ierr := s.repo.GetIntentByPayout(ctx, s.db.Pool, payoutID)
			if ierr != nil {
				return nil, true, ierr
			}
			return nil, true, s.markIntentUnknown(ctx, intent.ID, attempt.ID, providerErrorSummary(terr))
		}
	}
	if terr != nil {
		// Authoritative provider rejection (HTTP response received, no
		// transfer created): terminal failure of this attempt.
		kind := providerErrorSummary(terr)
		outcome := routing.AttemptOutcome{State: "failed", ErrorKind: kind}
		if err := s.markAttemptTerminalFailed(ctx, payoutID, attempt, res.provider, outcome, "worker"); err != nil {
			return nil, true, err
		}
		return &outcome, false, nil
	}
	// Authoritative transfer result.
	switch transfer.Status {
	case gateway.TransferSuccess:
		intent, ierr := s.repo.GetIntentByPayout(ctx, s.db.Pool, payoutID)
		if ierr != nil {
			return nil, true, ierr
		}
		return nil, true, s.applyTransferStatus(ctx, intent.ID, transfer, "worker")
	case gateway.TransferFailed:
		kind := string(gateway.ErrTerminal)
		outcome := routing.AttemptOutcome{State: "failed", ErrorKind: kind, TransferStatus: string(transfer.Status), RawStatus: transfer.RawStatus}
		if err := s.markAttemptTerminalFailed(ctx, payoutID, attempt, res.provider, outcome, "worker"); err != nil {
			return nil, true, err
		}
		return &outcome, false, nil
	default:
		// Processing, pending authorization (incl. Monnify MFA), awaiting
		// settlement, reversed-with-settlement-handling and unknown all stay
		// attached to this provider. No failover.
		intent, ierr := s.repo.GetIntentByPayout(ctx, s.db.Pool, payoutID)
		if ierr != nil {
			return nil, true, ierr
		}
		return nil, true, s.applyTransferStatus(ctx, intent.ID, transfer, "worker")
	}
}

// Ambiguity classification is owned by the provider adapters, which map
// DOCUMENTED provider response codes/statuses to gateway error kinds and
// default every unrecognized outcome to ambiguous (see monnify client.go
// do() and paystack adapter.go ProviderError). This service deliberately
// never inspects provider message text: substring heuristics on free-text
// messages miss real phrasings ("currently being processed") and must not
// decide whether money may be submitted to a second provider.

// routeAndCreateAttempt locks the payout+intent, evaluates routing with
// transaction-fresh funding/status, persists decision+attempt(+reservation)
// and commits BEFORE any network call. When prevOutcome is nil and a
// historical terminal attempt exists (manual retry / crash resume), the
// outcome is derived from that attempt.
func (s *Service) routeAndCreateAttempt(ctx context.Context, payoutID uuid.UUID, prevOutcome *routing.AttemptOutcome, manualRetry bool) (routeAttemptResult, error) {
	var out routeAttemptResult
	base, err := s.routeDescriptors(ctx)
	if err != nil {
		return out, err
	}
	// Claim the payout exactly like the legacy path.
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.fenceTarget(ctx, tx, "payout", payoutID); err != nil {
			return err
		}
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		switch p.Status {
		case StatusPending:
			if err := s.repo.MarkProcessing(ctx, tx, payoutID); err != nil {
				return err
			}
		case StatusProcessing:
			// Claimed already; continue.
		default:
			out.terminal = true
			return nil
		}
		intent, err := s.repo.EnsureIntentForPayout(ctx, tx, p)
		if err != nil {
			return err
		}
		if TerminalIntent(intent.State) && intent.State != IntentFailed {
			out.terminal = true
			// Caller (ProcessPayoutRouted) syncs via reconcile below by
			// treating terminal as done after this tx; perform sync after.
			out.existing = intent
			return nil
		}
		if intent.State != IntentCreated && intent.State != IntentFailed {
			// Already submitted/processing/unknown: owned. Never reroute.
			out.existing = intent
			return nil
		}
		locked, err := s.repo.GetIntentByPayoutForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		intent = locked
		out.intentFailed = intent.State == IntentFailed
		// Final acceptance §D: no NEW routed attempt, routing decision
		// effect, or provider funding reservation may be created while
		// quarantined. Already-submitted intents returned above as
		// `existing` (verification-only reconcile; settlement held in
		// the terminal txs). The boundary lock linearizes vs activation.
		if err := s.requireRecoveryClearedTx(ctx, tx); err != nil {
			return err
		}
		// Ownership gate for any NEW attempt in the routed path (existing
		// submitted intents reconciled above never reach here): tier >= 2
		// (liveness-backed ownership evidence) is required to submit.
		// Explicit retries also pass through here (RetryPayout already
		// checked, but tier may have dropped since).
		if err := s.requireOwnershipTier(ctx, tx, p.UserID); err != nil {
			return err
		}

		// Beneficiary facts (no account numbers leave this process into
		// routing decisions/logs).
		benFacts := routing.Beneficiary{RecipientCode: p.RecipientCode, RecipientProvider: "paystack"}
		bankCode := ""
		var beneficiaryID uuid.UUID
		if s.beneficiaries != nil {
			if b, berr := s.beneficiaries.GetByID(ctx, tx, p.BeneficiaryID); berr == nil && b != nil {
				beneficiaryID = b.ID
				bankCode = b.BankCode
				benFacts.AccountNumber = b.AccountNumber
				benFacts.BankCode = b.BankCode
				benFacts.AccountName = b.AccountName
				if b.RecipientCode != nil && *b.RecipientCode != "" {
					benFacts.RecipientCode = *b.RecipientCode
				}
			}
		}
		if bankCode == "" {
			bankCode = benFacts.BankCode
		}

		// Serialize funding allocation across workers for every candidate.
		names := descriptorNames(base)
		for _, n := range names {
			if err := s.repo.AdvisoryLockContext(ctx, tx, "routing_funding:"+n); err != nil {
				return err
			}
		}
		merged := append([]routing.Descriptor(nil), base...)
		for i := range merged {
			d := &merged[i]
			if st, serr := s.routingRepo.GetProviderStatus(ctx, tx, d.Name); serr == nil {
				if st.AdminDisabled {
					d.AdminDisabled = true
				}
			}
			// F4: re-derive verification from evidence inside the attempt
			// transaction. The legacy status boolean and config flags do
			// not authorize routing; only a passed, unexpired
			// transfer_initiation evidence record for this provider's
			// actual environment does.
			if valid, verr := s.routingRepo.VerifiedForTransfer(ctx, tx, d.Name, d.IsSandbox, time.Now()); verr == nil {
				d.Verified = valid
			} else {
				d.Verified = false
			}
			if snap, ok, ferr := s.routingRepo.LatestFunding(ctx, tx, d.Name, "NGN"); ferr == nil && ok {
				if d.Funding.ProviderVerified && !snap.ProviderVerified {
					// Provider-retrieved funding (descriptor) outranks an
					// operator-entered snapshot: keep it, refresh only the
					// reserved total under the advisory lock.
					reserved, _ := s.routingRepo.ReservedTotalSince(ctx, tx, d.Name, "NGN", d.Funding.VerifiedAt)
					d.Funding.ReservedKobo = reserved
				} else {
					cfgFee, cfgBuf := d.Funding.FeeKobo, d.Funding.MinBufferKobo
					reserved, _ := s.routingRepo.ReservedTotalSince(ctx, tx, d.Name, "NGN", snap.VerifiedAt)
					snap.ReservedKobo = reserved
					if snap.FeeKobo == 0 {
						snap.FeeKobo = cfgFee
					}
					if snap.MinBufferKobo == 0 {
						snap.MinBufferKobo = cfgBuf
					}
					d.Funding = snap
				}
			} else if d.Funding.Known {
				// No stored snapshot: descriptor funding (provider-fetched)
				// still gets a transactional reserved-total refresh.
				reserved, _ := s.routingRepo.ReservedTotalSince(ctx, tx, d.Name, "NGN", d.Funding.VerifiedAt)
				d.Funding.ReservedKobo = reserved
			}
		}
		verifiedBanks := map[string]bool{}
		if beneficiaryID != uuid.Nil && s.routingRepo != nil {
			if m, merr := s.routingRepo.ListVerifiedBankProviders(ctx, tx, beneficiaryID, bankCode); merr == nil {
				verifiedBanks = m
			}
		}

		// Previous attempt context.
		nextNo, err := s.repo.NextAttemptNo(ctx, tx, intent.ID)
		if err != nil {
			return err
		}
		attemptCount := nextNo - 1
		var latest *PaymentAttempt
		if attemptCount > 0 {
			latest, _ = s.repo.GetLatestAttempt(ctx, tx, intent.ID)
		}
		effectivePrev := prevOutcome
		if effectivePrev == nil && latest != nil {
			effectivePrev = outcomeFromAttempt(latest)
			if routing.ClassifyOutcome(*effectivePrev) == routing.FailureTerminal {
				out.derivedTerminal = true
			}
		}
		if effectivePrev != nil && !effectivePrev.Contradictory {
			// Contradictory financial evidence recorded for this payout
			// (e.g. a late success webhook for a superseded/terminal
			// attempt, see recordSupersededAttemptEvent): deny any
			// further automatic submission and leave the intent for
			// administrator reconciliation. Funds stay reserved.
			var contra bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(
				SELECT 1 FROM financial_discrepancies
				WHERE ((kind = 'late_event_after_failover' AND entity_id = $1)
			  OR (kind = 'webhook_payload_mismatch' AND (entity_id = $1 OR reference LIKE '%'||$2||'%')))
				  AND status IN ('open', 'acknowledged'))`,
				p.ID.String(), p.Reference).Scan(&contra); err == nil && contra {
				effectivePrev.Contradictory = true
			}
		}
		if effectivePrev != nil && effectivePrev.Contradictory {
			out.contradictory = true
		}
		// Explicit user retry (RetryPayout re-reserved funds under a fresh
		// user action) may make ONE fresh provider selection after a
		// terminal failure. It is never automatic failover: within this
		// invocation prevOutcome-driven iterations keep the strict policy,
		// and contradictory evidence above still blocks everything.
		if manualRetry && prevOutcome == nil && effectivePrev != nil && !effectivePrev.Contradictory &&
			routing.ClassifyOutcome(*effectivePrev) == routing.FailureTerminal {
			effectivePrev = nil
			out.derivedTerminal = false
		}
		original := s.router.Config().PrimaryProvider
		if latest != nil {
			original = latest.Provider
		} else if intent.Provider != nil && *intent.Provider != "" {
			original = *intent.Provider
		}
		req := routing.Request{
			IntentID:             intent.ID.String(),
			Operation:            gateway.CapTransferInitiation,
			AmountKobo:           p.AmountKobo,
			Currency:             "NGN",
			BankCode:             bankCode,
			PrimaryProvider:      s.router.Config().PrimaryProvider,
			OriginalProvider:     original,
			PreviousAttemptCount: attemptCount,
			PreviousOutcome:      effectivePrev,
			// A resumed invocation with any previous attempt is a failover
			// context (the previous provider is excluded from automatic
			// reselection), including after a restart following a
			// pre-submission rejection whose intent was reset to created.
			FailoverContext:        prevOutcome != nil || intent.State == IntentFailed || (attemptCount > 0 && effectivePrev != nil),
			HasRecipientCode:       benFacts.RecipientCode != "",
			RecipientProvider:      "paystack",
			HasExplicitDestination: benFacts.AccountNumber != "" && benFacts.BankCode != "" && benFacts.AccountName != "",
			VerifiedBankFor:        verifiedBanks,
		}
		if benFacts.RecipientCode == "" {
			req.RecipientProvider = ""
		}
		decCtx, cancel := context.WithTimeout(ctx, s.router.Config().DecisionTimeout)
		decision := s.router.Evaluate(decCtx, req, merged)
		cancel()
		if decision.SelectedProvider == "" {
			if _, ierr := s.routingRepo.InsertDecision(ctx, tx, intent.ID, nil, decision); ierr != nil {
				return ierr
			}
			from := intent.State
			if err := s.repo.AppendIntentEvent(ctx, tx, intent.ID, intent.CurrentAttemptID, from, from, "worker",
				"routing: no eligible provider ("+decision.Reason+")"); err != nil {
				return err
			}
			out.noProv = true
			return nil
		}
		if _, ok := s.transferServiceFor(decision.SelectedProvider); !ok {
			decision.SelectedProvider = ""
			decision.Reason = "selected_provider_unavailable"
			if _, ierr := s.routingRepo.InsertDecision(ctx, tx, intent.ID, nil, decision); ierr != nil {
				return ierr
			}
			out.noProv = true
			return nil
		}
		// Phase 16 submission-time reassessment (§C): durable
		// authorization revalidation immediately before the intent
		// transition that precedes the external provider call. A block
		// fails the payout in this tx (funds reversed via the standard
		// terminal path) and never reaches the provider.
		if blocked, rerr := s.reassessForSubmission(ctx, tx, p, decision.SelectedProvider); rerr != nil {
			return rerr
		} else if blocked {
			if ferr := s.failPayoutTx(ctx, tx, p, "Risk reassessment blocked provider submission."); ferr != nil {
				return ferr
			}
			if terr := s.transitionIntent(ctx, tx, intent, IntentFailed, "worker", "risk reassessment blocked submission"); terr != nil {
				return terr
			}
			out.blockedSubmission = true
			return nil
		}
		// Failover continuation: reopen the failed intent in this tx.
		if intent.State == IntentFailed {
			if err := s.repo.ResetIntentForRetry(ctx, tx, p.ID); err != nil {
				return err
			}
		}
		ref := attemptReference(p.Reference, decision.SelectedProvider, nextNo)
		a, err := s.repo.CreateAttempt(ctx, tx, intent.ID, nextNo, decision.SelectedProvider, ref)
		if err != nil {
			return err
		}
		provider := decision.SelectedProvider
		ok, err := s.repo.TransitionIntent(ctx, tx, intent.ID, IntentCreated, IntentSubmitted, &provider, &ref, nil)
		if err != nil || !ok {
			return err
		}
		if err := s.repo.SetIntentAttempt(ctx, tx, intent.ID, a.ID); err != nil {
			return err
		}
		if err := s.repo.AppendIntentEvent(ctx, tx, intent.ID, &a.ID, IntentCreated, IntentSubmitted, "worker",
			"provider submission started ("+decision.Reason+")"); err != nil {
			return err
		}
		decisionID, err := s.routingRepo.InsertDecision(ctx, tx, intent.ID, &a.ID, decision)
		if err != nil {
			return err
		}
		_ = decisionID
		// Funding reservation when authoritative funding is known.
		for i := range merged {
			if merged[i].Name == decision.SelectedProvider && merged[i].Funding.Known {
				if err := s.routingRepo.InsertReservation(ctx, tx, decision.SelectedProvider, intent.ID, a.ID,
					p.AmountKobo, merged[i].Funding.FeeKobo, "NGN"); err != nil {
					return err
				}
				break
			}
		}
		if err := s.repo.SetPayoutProvider(ctx, tx, p.ID, decision.SelectedProvider); err != nil {
			return err
		}
		out.attempt = a
		out.provider = decision.SelectedProvider
		out.mode = beneficiaryModeFor(merged, decision.SelectedProvider)
		out.ben = benFacts
		return nil
	})
	if err != nil {
		return out, err
	}
	if out.terminal && out.existing != nil {
		// Sync the payout projection from the terminal intent (safe paths
		// in syncFromTerminalIntent never rewind money).
		if terr := s.syncFromTerminalIntent(ctx, out.existing); terr != nil {
			return out, terr
		}
		out.existing = nil
		out.terminal = true
	}
	return out, nil
}

func descriptorNames(ds []routing.Descriptor) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Name)
	}
	return out
}

func beneficiaryModeFor(ds []routing.Descriptor, provider string) string {
	for _, d := range ds {
		if d.Name == provider {
			if d.BeneficiaryMode != "" {
				return d.BeneficiaryMode
			}
			break
		}
	}
	switch provider {
	case "paystack":
		return routing.ModeRecipientCode
	case "monnify":
		return routing.ModeExplicitDestination
	default:
		return routing.ModeEither
	}
}

// attemptReference gives every provider attempt a unique, deterministic,
// provider-specific reference. Provider-specific idempotency is therefore
// derived from the canonical intent (payout allocation) + provider +
// attempt number, never by reusing another provider's reference.
func attemptReference(canonical, provider string, attemptNo int) string {
	if attemptNo <= 1 {
		return canonical
	}
	return fmt.Sprintf("%s:%s:%d", canonical, provider, attemptNo)
}

func outcomeFromAttempt(a *PaymentAttempt) *routing.AttemptOutcome {
	o := &routing.AttemptOutcome{State: a.State}
	if a.ErrorClass != nil {
		o.ErrorKind = *a.ErrorClass
	}
	if a.ProviderStatus != nil {
		o.RawStatus = *a.ProviderStatus
	}
	if a.State == "failed" {
		o.TransferStatus = string(gateway.TransferFailed)
		// Contradictory evidence persisted on the attempt itself: the
		// provider also reported a success-like status for an attempt we
		// recorded as failed. Automatic submission of any kind (retry or
		// failover) is denied downstream until an administrator resolves
		// the discrepancy.
		if a.ProviderStatus != nil && providerStatusLooksSuccessful(*a.ProviderStatus) {
			o.Contradictory = true
		}
	}
	if a.State == "rejected_before_submission" {
		o.PreSubmission = true
	}
	return o
}

// providerStatusLooksSuccessful reports whether a raw provider status is a
// success state. Used only to DETECT contradictory persisted evidence
// (failed attempt + success status), never to authorize money movement.
func providerStatusLooksSuccessful(raw string) bool {
	u := strings.ToUpper(strings.TrimSpace(raw))
	return u == "SUCCESS" || u == "SUCCEEDED" || u == "COMPLETED"
}

// markPreSubmissionRejected records a local rejection: attempt history is
// preserved, intent returns to created, funds stay reserved, no payout
// terminal transition occurs.
func (s *Service) markPreSubmissionRejected(ctx context.Context, attemptID uuid.UUID, provider, errClass string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		intent, err := s.intentForAttempt(ctx, tx, attemptID)
		if err != nil {
			return err
		}
		if intent == nil || TerminalIntent(intent.State) {
			return nil
		}
		ps := "rejected_before_submission"
		ec := errClass
		if err := s.repo.UpdateAttempt(ctx, tx, attemptID, "rejected_before_submission", &ps, &ec); err != nil {
			return err
		}
		if err := s.repo.UpdateAttemptOutcomeClass(ctx, tx, attemptID, routing.FailurePreSubmissionRejected); err != nil {
			return err
		}
		if s.routingRepo != nil {
			_ = s.routingRepo.SetReservationStatusByAttempt(ctx, tx, attemptID, "released")
		}
		if intent.State == IntentCreated {
			return nil
		}
		if err := s.repo.ResetIntentAfterPreSubmissionRejection(ctx, tx, intent.ID, errClass); err != nil {
			return err
		}
		aid := attemptID
		return s.repo.AppendIntentEvent(ctx, tx, intent.ID, &aid, IntentSubmitted, IntentCreated, "worker",
			"rejected before submission by "+provider+"; no financial call made")
	})
}

// markAttemptTerminalFailed marks one attempt authoritatively failed WITHOUT
// releasing user funds. Automatic cross-provider resubmission never follows
// (F3): the caller fails the payout via failPayout (funds released exactly
// once) unless an explicit user retry later re-attempts.
func (s *Service) markAttemptTerminalFailed(ctx context.Context, payoutID uuid.UUID, attempt *PaymentAttempt, provider string, outcome routing.AttemptOutcome, actor string) error {
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		p, err := s.repo.GetForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		_ = p
		intent, err := s.repo.GetIntentByPayoutForUpdate(ctx, tx, payoutID)
		if err != nil {
			return err
		}
		// Final acceptance §D: terminal-failure marking releases the
		// provider funding reservation — held during quarantine with the
		// attempt preserved as submitted for post-clearance reconcile.
		if err := s.requireRecoveryClearedTx(ctx, tx); err != nil {
			return err
		}
		if intent.State == IntentSucceeded || intent.State == IntentFailed {
			// Already terminal (e.g. a webhook won the race): do not rewind.
			if intent.CurrentAttemptID != nil && *intent.CurrentAttemptID == attempt.ID {
				return nil
			}
			if intent.State == IntentFailed {
				return nil
			}
		}
		class := routing.ClassifyOutcome(outcome)
		ec := outcome.ErrorKind
		if ec == "" {
			ec = class
		}
		var ps *string
		if outcome.RawStatus != "" {
			ps = &outcome.RawStatus
		} else if outcome.TransferStatus != "" {
			v := outcome.TransferStatus
			ps = &v
		}
		if err := s.repo.UpdateAttempt(ctx, tx, attempt.ID, "failed", ps, &ec); err != nil {
			return err
		}
		if err := s.repo.UpdateAttemptOutcomeClass(ctx, tx, attempt.ID, class); err != nil {
			return err
		}
		if s.routingRepo != nil {
			_ = s.routingRepo.SetReservationStatusByAttempt(ctx, tx, attempt.ID, "released")
		}
		from := intent.State
		ok, err := s.repo.TransitionIntent(ctx, tx, intent.ID, from, IntentFailed, nil, nil, &ec)
		if err != nil || !ok {
			return err
		}
		return s.repo.AppendIntentEvent(ctx, tx, intent.ID, &attempt.ID, from, IntentFailed, actor,
			"authoritative terminal failure ("+class+") via "+provider+"; no automatic resubmission (F3)")
	})
}

func (s *Service) intentForAttempt(ctx context.Context, tx pgx.Tx, attemptID uuid.UUID) (*PaymentIntent, error) {
	var intentID uuid.UUID
	// Reuse the attempt row's intent by loading attempts through the pool
	// querier interface (tx satisfies it).
	err := tx.QueryRow(ctx, `SELECT intent_id FROM payment_attempts WHERE id = $1`, attemptID).Scan(&intentID)
	if err != nil {
		return nil, database.MapError(err)
	}
	return s.repo.GetIntentForUpdate(ctx, tx, intentID)
}

var _ = beneficiary.Beneficiary{}
var _ = strings.TrimSpace
var _ = errors.Is
