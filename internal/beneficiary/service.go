package beneficiary

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/risk"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var nubanPattern = regexp.MustCompile(`^\d{10}$`)

// MappingWriter persists provider-specific beneficiary bank mappings with
// verification provenance (implemented by payment/routing.Repository).
type MappingWriter interface {
	UpsertBeneficiaryMapping(ctx context.Context, q database.Querier, beneficiaryID uuid.UUID, provider, bankCode, status, verificationMethod string, verifiedAt *time.Time) error
}

// Service implements beneficiary use cases.
type Service struct {
	db            *database.DB
	repo          *Repository
	banks         gateway.BankDirectory
	beneficiaries gateway.BeneficiaryRegistrar

	// Provider-specific bank mapping verification (F2, optional; wired by
	// app startup when the secondary provider is registered). When nil,
	// no mappings are recorded and secondary routing stays ineligible.
	mappings              MappingWriter
	registrationProvider  string
	secondaryProvider     string
	secondaryBankVerifier gateway.BankDirectory
	riskSvc               *risk.Service

	bankMu     sync.Mutex
	bankCache  []gateway.Bank
	bankExpiry time.Time
}

// NewService wires the beneficiary service to provider-neutral gateway
// interfaces. A disabled provider fails explicitly at call time.
func NewService(db *database.DB, repo *Repository, banks gateway.BankDirectory, beneficiaries gateway.BeneficiaryRegistrar) *Service {
	return &Service{db: db, repo: repo, banks: banks, beneficiaries: beneficiaries}
}

// riskSvc is the optional Phase 16 engine (nil = legacy behaviour in
// unit constructions; app wiring always sets it).
var _ = risk.DecisionAllow

// WithRisk wires the Phase 16 risk engine: destination digests,
// version binding, and create/update lifecycle assessments.
func (s *Service) WithRisk(svc *risk.Service) *Service {
	s.riskSvc = svc
	return s
}

func (s *Service) riskGate(ctx context.Context, in risk.OpInput) error {
	if s.riskSvc == nil {
		return nil
	}
	res, err := s.riskSvc.AssessStandalone(ctx, in)
	if err != nil {
		return err
	}
	switch res.EffectiveDecision {
	case risk.DecisionBlock:
		return ErrRiskBlocked
	case risk.DecisionHold, risk.DecisionStepUp, risk.DecisionReview:
		return ErrRiskHold
	}
	return nil
}

func (s *Service) digest(bankCode, account string) string {
	if s.riskSvc == nil {
		return ""
	}
	return s.riskSvc.DestinationDigest(bankCode, account)
}

// WithMappingVerification enables provider-specific beneficiary bank mapping
// recording: the registration provider (whose recipient registration proves
// the bank+account pair) and a secondary provider verified live through its
// own bank list + account resolution. Bank codes are never assumed
// interchangeable across providers; each mapping is verified and recorded
// per provider, and invalidated when beneficiary details change.
func (s *Service) WithMappingVerification(w MappingWriter, registrationProvider, secondaryProvider string, secondaryVerifier gateway.BankDirectory) *Service {
	s.mappings = w
	s.registrationProvider = registrationProvider
	s.secondaryProvider = secondaryProvider
	s.secondaryBankVerifier = secondaryVerifier
	return s
}

// recordMappings persists provider-specific bank mappings for a newly
// created or changed beneficiary. Registration with the primary provider
// proves the bank+account pair for that provider; the secondary provider is
// verified live through its OWN bank list and account resolution (codes are
// never assumed interchangeable). Failures record an unverified mapping
// (never authorizing routing) rather than failing beneficiary creation,
// whose primary registration already succeeded.
func (s *Service) recordMappings(ctx context.Context, b *Beneficiary) {
	if s.mappings == nil {
		return
	}
	now := time.Now().UTC()
	upsert := func(provider, status, method string, verifiedAt *time.Time) {
		if err := s.mappings.UpsertBeneficiaryMapping(ctx, s.db.Pool, b.ID, provider, b.BankCode, status, method, verifiedAt); err != nil {
			slogWarnMapping(ctx, provider, err)
		}
	}
	if s.registrationProvider != "" {
		upsert(s.registrationProvider, "verified", "recipient_registration", &now)
	}
	if s.secondaryBankVerifier != nil && s.secondaryProvider != "" {
		p := s.secondaryProvider
		banks, err := s.secondaryBankVerifier.ListBanks(ctx)
		if err != nil {
			upsert(p, "unverified", p+"_bank_list_unavailable", nil)
			return
		}
		supported := false
		for _, bank := range banks {
			if strings.EqualFold(strings.TrimSpace(bank.Code), strings.TrimSpace(b.BankCode)) {
				supported = true
				break
			}
		}
		if !supported {
			upsert(p, "unverified", p+"_bank_not_in_provider_list", nil)
			return
		}
		resolved, err := s.secondaryBankVerifier.ResolveAccount(ctx, b.AccountNumber, b.BankCode)
		if err != nil || resolved == nil || resolved.AccountName == "" {
			upsert(p, "unverified", p+"_name_enquiry_failed", nil)
			return
		}
		if !namesMatch(resolved.AccountName, b.AccountName) {
			upsert(p, "unverified", p+"_name_mismatch", nil)
			return
		}
		upsert(p, "verified", p+"_name_enquiry+bank_list", &now)
	}
}

// invalidateMappings marks all provider mappings for a beneficiary
// unverified (details changed or beneficiary deleted).
func (s *Service) invalidateMappings(ctx context.Context, b *Beneficiary, method string) {
	if s.mappings == nil {
		return
	}
	for _, provider := range []string{s.registrationProvider, s.secondaryProvider} {
		if provider == "" {
			continue
		}
		if err := s.mappings.UpsertBeneficiaryMapping(ctx, s.db.Pool, b.ID, provider, b.BankCode, "unverified", method, nil); err != nil {
			slogWarnMapping(ctx, provider, err)
		}
	}
}

func namesMatch(a, b string) bool {
	norm := func(s string) string { return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ") }
	return norm(a) == norm(b)
}

func slogWarnMapping(ctx context.Context, provider string, err error) {
	// Mapping failures must never fail beneficiary management; they only
	// affect secondary routing eligibility (fail-closed). Log the provider
	// and error class only — never account data.
	slog.WarnContext(ctx, "beneficiary mapping upsert failed", "provider", provider, "error", err.Error())
}

// Bank is a directory entry.
type Bank struct {
	Name string `json:"name"`
	Code string `json:"code"`
	Slug string `json:"slug"`
}

// Banks returns the Nigerian bank directory, cached for an hour.
func (s *Service) Banks(ctx context.Context) ([]Bank, error) {
	s.bankMu.Lock()
	if time.Now().Before(s.bankExpiry) && len(s.bankCache) > 0 {
		cached := s.bankCache
		s.bankMu.Unlock()
		return toBanks(cached), nil
	}
	s.bankMu.Unlock()

	banks, err := s.banks.ListBanks(ctx)
	if err != nil {
		return nil, mapProviderErr(err)
	}
	s.bankMu.Lock()
	s.bankCache, s.bankExpiry = banks, time.Now().Add(time.Hour)
	s.bankMu.Unlock()
	return toBanks(banks), nil
}

func toBanks(in []gateway.Bank) []Bank {
	out := make([]Bank, 0, len(in))
	for _, b := range in {
		out = append(out, Bank{Name: b.Name, Code: b.Code, Slug: b.Slug})
	}
	return out
}

// ResolvedAccount is a validated account.
type ResolvedAccount struct {
	AccountNumber string `json:"account_number"`
	AccountName   string `json:"account_name"`
	BankCode      string `json:"bank_code"`
}

// Resolve validates an account number with the bank.
func (s *Service) Resolve(ctx context.Context, accountNumber, bankCode string) (*ResolvedAccount, error) {
	accountNumber, bankCode = strings.TrimSpace(accountNumber), strings.TrimSpace(bankCode)
	if !nubanPattern.MatchString(accountNumber) || bankCode == "" {
		return nil, ErrInvalidAccount
	}
	resolved, err := s.banks.ResolveAccount(ctx, accountNumber, bankCode)
	if err != nil {
		return nil, mapProviderErr(err)
	}
	if resolved.AccountName == "" {
		return nil, ErrInvalidAccount
	}
	return &ResolvedAccount{AccountNumber: resolved.AccountNumber, AccountName: resolved.AccountName, BankCode: bankCode}, nil
}

// CreateInput describes a new beneficiary.
type CreateInput struct {
	Name          string
	BankCode      string
	BankName      string
	AccountNumber string
}

// Create resolves the account, registers a Paystack recipient and stores the
// beneficiary.
func (s *Service) Create(ctx context.Context, userID uuid.UUID, in CreateInput) (*Beneficiary, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.BankCode = strings.TrimSpace(in.BankCode)
	in.BankName = strings.TrimSpace(in.BankName)
	in.AccountNumber = strings.TrimSpace(in.AccountNumber)
	if in.Name == "" || len(in.Name) > 120 || !nubanPattern.MatchString(in.AccountNumber) || in.BankCode == "" {
		return nil, ErrInvalidAccount
	}
	if s.beneficiaries == nil {
		// Configured provider has no recipient-registration concept
		// (e.g. Monnify): fail explicitly, never panic.
		return nil, ErrProviderUnavailable
	}
	resolved, err := s.Resolve(ctx, in.AccountNumber, in.BankCode)
	if err != nil {
		return nil, err
	}
	// Phase 16: assess BEFORE the irreversible provider registration
	// (rapid-creation velocity; hard prohibitions always enforced).
	if err := s.riskGate(ctx, risk.OpInput{
		OperationType: risk.OpBeneficiaryCreate, OperationID: "",
		OperationInstance: "beneficiary-create:" + userID.String() + ":" + s.digest(in.BankCode, in.AccountNumber) + ":" + uuid.NewString(),
		UserID:            userID, AmountKobo: 0,
	}); err != nil {
		return nil, err
	}
	recipient, err := s.beneficiaries.RegisterBeneficiary(ctx, gateway.BeneficiaryRequest{Name: resolved.AccountName, AccountNumber: in.AccountNumber, BankCode: in.BankCode})
	if err != nil {
		return nil, mapProviderErr(err)
	}
	b := &Beneficiary{
		UserID: userID, Name: in.Name, BankCode: in.BankCode, BankName: in.BankName,
		AccountNumber: in.AccountNumber, AccountName: resolved.AccountName,
		RecipientCode: &recipient.RecipientCode, Status: "active",
		DestinationVersion: 1, DestinationDigest: s.digest(in.BankCode, in.AccountNumber),
	}
	if err := s.repo.Create(ctx, s.db.Pool, b); err != nil {
		if errors.Is(err, database.ErrConflict) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	s.recordMappings(ctx, b)
	return b, nil
}

// UpdateInput contains optional changes.
type UpdateInput struct {
	Name          *string
	BankCode      *string
	BankName      *string
	AccountNumber *string
}

// Update applies changes, re-validating and re-registering the recipient when
// the account changes.
func (s *Service) Update(ctx context.Context, userID, id uuid.UUID, in UpdateInput) (*Beneficiary, error) {
	b, err := s.repo.GetForUser(ctx, s.db.Pool, id, userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 120 {
			return nil, ErrInvalidAccount
		}
		b.Name = name
	}
	accountChanged := false
	if in.BankCode != nil && strings.TrimSpace(*in.BankCode) != b.BankCode {
		b.BankCode, accountChanged = strings.TrimSpace(*in.BankCode), true
	}
	if in.BankName != nil {
		b.BankName = strings.TrimSpace(*in.BankName)
	}
	if in.AccountNumber != nil && strings.TrimSpace(*in.AccountNumber) != b.AccountNumber {
		b.AccountNumber, accountChanged = strings.TrimSpace(*in.AccountNumber), true
	}
	if accountChanged {
		if s.beneficiaries == nil {
			return nil, ErrProviderUnavailable
		}
		resolved, err := s.Resolve(ctx, b.AccountNumber, b.BankCode)
		if err != nil {
			return nil, err
		}
		// Phase 16: bind the change to the NEW material destination
		// before re-registration; version bump + digest persist with
		// the update below, invalidating stale authorizations.
		newDigest := s.digest(b.BankCode, b.AccountNumber)
		if err := s.riskGate(ctx, risk.OpInput{
			OperationType: risk.OpBeneficiaryUpdate, OperationID: b.ID.String(),
			OperationInstance: "beneficiary-update:" + b.ID.String() + ":" + newDigest,
			UserID:            userID, BeneficiaryID: &b.ID, AmountKobo: 0,
		}); err != nil {
			return nil, err
		}
		recipient, err := s.beneficiaries.RegisterBeneficiary(ctx, gateway.BeneficiaryRequest{Name: resolved.AccountName, AccountNumber: b.AccountNumber, BankCode: b.BankCode})
		if err != nil {
			return nil, mapProviderErr(err)
		}
		b.AccountName = resolved.AccountName
		b.RecipientCode = &recipient.RecipientCode
		b.DestinationVersion++
		now := time.Now().UTC()
		b.DestinationChangedAt = &now
		b.DestinationDigest = newDigest
	}
	var updated *Beneficiary
	err = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('beneficiary:' || $1::text, 0))`, b.ID); err != nil {
			return database.MapError(err)
		}
		u, err := s.repo.Update(ctx, tx, b)
		if err == nil {
			updated = u
		}
		return err
	})
	if err != nil {
		if errors.Is(err, database.ErrConflict) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	if accountChanged {
		// Bank/account changed: previous provider mappings no longer
		// describe this destination. Re-verify from scratch (the
		// re-registration above already proved the pair for the
		// registration provider; the secondary is re-resolved live).
		s.recordMappings(ctx, updated)
	}
	return updated, nil
}

// Delete archives a beneficiary.
func (s *Service) Delete(ctx context.Context, userID, id uuid.UUID) error {
	if s.mappings != nil {
		if b, err := s.repo.GetForUser(ctx, s.db.Pool, id, userID); err == nil {
			s.invalidateMappings(ctx, b, "beneficiary_deleted")
		}
	}
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('beneficiary:' || $1::text, 0))`, id); err != nil {
			return database.MapError(err)
		}
		return s.repo.SoftDelete(ctx, tx, id, userID)
	})
	if errors.Is(err, database.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// List returns a user's beneficiaries.
func (s *Service) List(ctx context.Context, userID uuid.UUID, limit, offset int) ([]Beneficiary, error) {
	return s.repo.List(ctx, s.db.Pool, userID, limit, offset)
}

// Get returns one beneficiary.
func (s *Service) Get(ctx context.Context, userID, id uuid.UUID) (*Beneficiary, error) {
	b, err := s.repo.GetForUser(ctx, s.db.Pool, id, userID)
	if errors.Is(err, database.ErrNotFound) {
		return nil, ErrNotFound
	}
	return b, err
}

func mapProviderErr(err error) error {
	if pe, ok := gateway.AsProviderError(err); ok {
		switch pe.Kind {
		case gateway.ErrUnavailable, gateway.ErrAuthentication, gateway.ErrUnsupported:
			return ErrProviderUnavailable
		case gateway.ErrInvalidRequest, gateway.ErrTerminal:
			return ErrInvalidAccount
		}
	}
	return err
}
