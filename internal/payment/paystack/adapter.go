package paystack

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// ProviderName is the stable identifier stored on financial rows.
const ProviderName = "paystack"

// Adapter exposes the Paystack client through the provider-neutral gateway
// interfaces. All Paystack-specific payloads stay inside this package.
type Adapter struct {
	client *Client
	// webhookSecrets are whsec_ signing secrets for the new
	// Paystack-Signature scheme (current first, previous second
	// during rotation overlap). Empty = new scheme not configured;
	// only the legacy header is then accepted.
	webhookSecrets []string
	signingMode    string // legacy|dual|modern (default dual)
}

// SetSigningMode configures accepted Paystack signature schemes:
// "legacy" (x-paystack-signature only), "modern"
// (Paystack-Signature whsec_ only — valid legacy signatures are
// rejected), or "dual" (new header preferred when present, legacy
// only when absent). Empty defaults to dual.
func (a *Adapter) SetSigningMode(mode string) {
	switch mode {
	case "legacy", "modern", "dual":
		a.signingMode = mode
	default:
		a.signingMode = "dual"
	}
}

// SetWebhookSecrets configures whsec_ signing secrets (current,
// previous) for the new Paystack-Signature scheme.
func (a *Adapter) SetWebhookSecrets(secrets ...string) {
	a.webhookSecrets = nil
	for _, s := range secrets {
		if strings.HasPrefix(s, "whsec_") {
			a.webhookSecrets = append(a.webhookSecrets, s)
		}
	}
}

// NewAdapter wraps a Paystack client.
func NewAdapter(c *Client) *Adapter { return &Adapter{client: c} }

// Name implements gateway.Provider.
func (a *Adapter) Name() string { return ProviderName }

// Capabilities implements gateway.Provider.
func (a *Adapter) Capabilities() gateway.Capabilities {
	return gateway.Capabilities{
		gateway.CapVirtualAccounts:            true,
		gateway.CapVirtualAccountVerification: true,
		gateway.CapBankListing:                true,
		gateway.CapAccountResolution:          true,
		gateway.CapBeneficiaryRegistration:    true,
		gateway.CapTransferInitiation:         true,
		gateway.CapTransferVerification:       true,
		gateway.CapTransactionListing:         true,
		gateway.CapDepositDiscovery:           true,
		gateway.CapWebhookVerification:        true,
		gateway.CapWebhookNormalization:       true,
		gateway.CapHealthMonitoring:           true,
	}
}

// ProviderError converts a Paystack client error into the canonical error
// model. Unknown errors are ambiguous, never confirmed failures.
func ProviderError(operation string, err error) *gateway.ProviderError {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrDisabled) {
		return &gateway.ProviderError{Provider: ProviderName, Operation: operation,
			Kind: gateway.ErrUnavailable, Message: "paystack integration is not configured"}
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		kind := gateway.ClassifyHTTPStatus(apiErr.StatusCode)
		if apiErr.StatusCode < 400 {
			// HTTP 200 with status:false envelope failure. The outcome of a
			// financial write carrying this response is NOT an authoritative
			// rejection: classify ambiguous so callers verify through the
			// same provider and never fail over on message text.
			kind = gateway.ErrAmbiguous
		}
		msg := strings.ToLower(apiErr.Message)
		if apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusUnprocessableEntity {
			if strings.Contains(msg, "insufficient") && (strings.Contains(msg, "balance") || strings.Contains(msg, "fund")) {
				kind = gateway.ErrInsufficientFunding
			}
		}
		return &gateway.ProviderError{Provider: ProviderName, Operation: operation, Kind: kind,
			StatusCode: apiErr.StatusCode, Message: apiErr.Message, RetryAfter: apiErr.RetryAfter, Err: err}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &gateway.ProviderError{Provider: ProviderName, Operation: operation, Kind: gateway.ErrTimeout, Err: err}
	}
	return &gateway.ProviderError{Provider: ProviderName, Operation: operation, Kind: gateway.ErrAmbiguous, Err: err}
}

// ProvisionVirtualAccount implements gateway.VirtualAccountProvisioner.
func (a *Adapter) ProvisionVirtualAccount(ctx context.Context, req gateway.VirtualAccountRequest) (*gateway.VirtualAccount, error) {
	customer, err := a.client.CreateCustomer(ctx, req.Email, req.FirstName, req.LastName, req.Phone)
	if err != nil {
		return nil, ProviderError("create_customer", err)
	}
	account, err := a.client.CreateDedicatedAccount(ctx, customer.Code, req.PreferredBank)
	if err != nil {
		return nil, ProviderError("create_dedicated_account", err)
	}
	if account.AccountNumber == "" {
		return nil, gateway.TerminalError(ProviderName, "create_dedicated_account", "", "provider returned an empty account number")
	}
	return &gateway.VirtualAccount{
		Provider: ProviderName, CustomerCode: customer.Code, AccountNumber: account.AccountNumber,
		AccountName: account.AccountName, BankName: account.BankName, Currency: account.Currency, Active: account.Active,
	}, nil
}

// GetVirtualAccount implements gateway.VirtualAccountVerifier using the
// documented Fetch Customer endpoint, which includes the dedicated account.
func (a *Adapter) GetVirtualAccount(ctx context.Context, customerCode string) (*gateway.VirtualAccount, error) {
	c, err := a.client.FetchCustomer(ctx, customerCode)
	if err != nil {
		return nil, ProviderError("fetch_customer", err)
	}
	d := c.DedicatedAccount
	return &gateway.VirtualAccount{
		Provider: ProviderName, CustomerCode: c.CustomerCode, AccountNumber: d.AccountNumber,
		AccountName: d.AccountName, BankName: d.Bank.Name, Currency: d.Currency, Active: d.Active,
	}, nil
}

// ListBanks implements gateway.BankDirectory.
func (a *Adapter) ListBanks(ctx context.Context) ([]gateway.Bank, error) {
	banks, err := a.client.ListBanks(ctx)
	if err != nil {
		return nil, ProviderError("list_banks", err)
	}
	out := make([]gateway.Bank, 0, len(banks))
	for _, b := range banks {
		out = append(out, gateway.Bank{Name: b.Name, Code: b.Code, Slug: b.Slug, Country: b.Country})
	}
	return out, nil
}

// ResolveAccount implements gateway.BankDirectory.
func (a *Adapter) ResolveAccount(ctx context.Context, accountNumber, bankCode string) (*gateway.ResolvedAccount, error) {
	r, err := a.client.ResolveAccount(ctx, accountNumber, bankCode)
	if err != nil {
		return nil, ProviderError("resolve_account", err)
	}
	return &gateway.ResolvedAccount{AccountNumber: r.AccountNumber, AccountName: r.AccountName, BankCode: bankCode}, nil
}

// RegisterBeneficiary implements gateway.BeneficiaryRegistrar.
func (a *Adapter) RegisterBeneficiary(ctx context.Context, req gateway.BeneficiaryRequest) (*gateway.BeneficiaryRegistration, error) {
	r, err := a.client.CreateTransferRecipient(ctx, req.Name, req.AccountNumber, req.BankCode)
	if err != nil {
		return nil, ProviderError("create_transfer_recipient", err)
	}
	return &gateway.BeneficiaryRegistration{Provider: ProviderName, RecipientCode: r.RecipientCode, Name: r.Name, Domain: "nuban"}, nil
}

// InitiateTransfer implements gateway.TransferService.
func (a *Adapter) InitiateTransfer(ctx context.Context, req gateway.TransferRequest) (*gateway.TransferResult, error) {
	t, err := a.client.InitiateTransfer(ctx, req.RecipientCode, req.AmountKobo, req.Reason, req.Reference)
	if err != nil {
		return nil, ProviderError("initiate_transfer", err)
	}
	return toTransferResult(t), nil
}

// VerifyTransfer implements gateway.TransferService.
func (a *Adapter) VerifyTransfer(ctx context.Context, reference string) (*gateway.TransferResult, error) {
	t, err := a.client.VerifyTransfer(ctx, reference)
	if err != nil {
		return nil, ProviderError("verify_transfer", err)
	}
	return toTransferResult(t), nil
}

func toTransferResult(t *Transfer) *gateway.TransferResult {
	if t == nil {
		return nil
	}
	return &gateway.TransferResult{
		Provider: ProviderName, Reference: t.Reference, ProviderReference: t.Reference,
		TransferCode: t.TransferCode, Status: gateway.NormalizeTransferStatus(t.Status), RawStatus: t.Status,
		AmountKobo: t.Amount, Reason: t.Reason, FailureReason: t.FailureReason,
	}
}

// ListTransactions implements gateway.TransactionService.
func (a *Adapter) ListTransactions(ctx context.Context, q gateway.TransactionQuery) ([]gateway.DepositRecord, error) {
	txs, err := a.client.ListTransactions(ctx, q.From, q.To, q.Page, q.PerPage)
	if err != nil {
		return nil, ProviderError("list_transactions", err)
	}
	out := make([]gateway.DepositRecord, 0, len(txs))
	for i := range txs {
		out = append(out, toDepositRecord(&txs[i]))
	}
	return out, nil
}

// VerifyTransaction implements gateway.TransactionService.
func (a *Adapter) VerifyTransaction(ctx context.Context, reference string) (*gateway.DepositRecord, error) {
	t, err := a.client.VerifyTransaction(ctx, reference)
	if err != nil {
		return nil, ProviderError("verify_transaction", err)
	}
	d := toDepositRecord(t)
	return &d, nil
}

func toDepositRecord(t *Transaction) gateway.DepositRecord {
	d := gateway.DepositRecord{
		Provider: ProviderName, Reference: t.Reference, AmountKobo: t.Amount, Currency: t.Currency,
		Status: gateway.NormalizeDepositStatus(t.Status), RawStatus: t.Status,
		CustomerEmail: t.Customer.Email, CustomerCode: t.Customer.CustomerCode,
		Channel:                 t.Authorization.Channel,
		ReceiverAccountNumber:   t.Authorization.ReceiverBankAccountNumber,
		ReceiverBank:            t.Authorization.ReceiverBank,
		SenderName:              t.Authorization.SenderName,
		SenderBank:              t.Authorization.SenderBank,
		SenderBankAccountNumber: t.Authorization.SenderBankAccountNumber,
		Narration:               t.Authorization.Narration,
	}
	if d.Channel == "" {
		d.Channel = t.Channel
	}
	if t.PaidAt != "" {
		if ts, err := time.Parse(time.RFC3339, t.PaidAt); err == nil {
			d.PaidAt = &ts
		}
	}
	return d
}

// WebhookTolerance is the documented replay window for the new
// Paystack-Signature scheme (official docs, 2026-12).
const WebhookTolerance = 300 * time.Second

// VerifyWebhook implements gateway.WebhookVerifier. Scheme selection
// is explicit and downgrade-proof: when the new Paystack-Signature
// header is present it MUST verify under a configured whsec_ secret
// (any v1, current or previous, within tolerance); the legacy
// x-paystack-signature is consulted only when the new header is
// absent. Duplicate single-value headers are rejected.
func (a *Adapter) VerifyWebhook(body []byte, headers http.Header) bool {
	_, ok := a.VerifyWebhookWithKid(body, headers)
	return ok
}

// VerifyWebhookWithKid additionally returns the matched key id
// ("whk_…" for the new scheme, "legacy" for the old header) for
// audit-safe recording. Signature values themselves are never returned.
func (a *Adapter) VerifyWebhookWithKid(body []byte, headers http.Header) (string, bool) {
	if len(headers.Values("Paystack-Signature")) > 1 || len(headers.Values("X-Paystack-Signature")) > 1 {
		return "", false
	}
	mode := a.signingMode
	if mode == "" {
		mode = "dual"
	}
	if hdr := headers.Get("Paystack-Signature"); hdr != "" {
		if mode == "legacy" {
			// Legacy-only policy: the modern header is not an accepted
			// scheme. A request carrying only the modern header has no
			// legacy signature and is rejected below; a request with
			// both still verifies via the legacy header only.
			if headers.Get("X-Paystack-Signature") == "" {
				return "", false
			}
		} else {
			if len(a.webhookSecrets) == 0 {
				return "", false // new header present but no whsec configured: fail closed, no downgrade
			}
			return verifyNewHeader(body, hdr, a.webhookSecrets, time.Now())
		}
	}
	if mode == "modern" {
		return "", false // modern-only policy: legacy-only requests are rejected even if valid
	}
	if s := headers.Get("X-Paystack-Signature"); s != "" {
		if !validHex128(s) {
			return "", false
		}
		if VerifyWebhookSignature(body, s, a.client.secretKey) {
			return "legacy", true
		}
		return "", false
	}
	return "", false
}

func validHex128(s string) bool {
	if len(s) != 128 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// verifyNewHeader implements the official Paystack-Signature scheme:
// header "t=<unix>,v1=<kid>:<hex128>[,v1=…]"; MAC is HMAC-SHA512 over
// "<t>.<rawBody>" keyed with the whole whsec_ secret; |now−t| ≤ 300s;
// any v1 matching any configured secret authenticates.
func verifyNewHeader(body []byte, header string, secrets []string, now time.Time) (string, bool) {
	var tUnix int64 = -1
	var sigs []string
	kids := map[string]string{}
	for _, part := range strings.Split(header, ",") {
		k, v, found := strings.Cut(part, "=")
		if !found {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			if tUnix >= 0 {
				return "", false // duplicate t
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return "", false
			}
			tUnix = n
		case "v1":
			kid, sig, hasSep := strings.Cut(v, ":")
			if !hasSep || !validHex128(sig) {
				continue
			}
			sigs = append(sigs, strings.ToLower(sig))
			kids[strings.ToLower(sig)] = kid
		default:
			// Unknown fields are ignored per official docs.
		}
	}
	if tUnix < 0 || len(sigs) == 0 {
		return "", false
	}
	diff := now.Sub(time.Unix(tUnix, 0))
	if diff > WebhookTolerance || diff < -WebhookTolerance {
		return "", false
	}
	msg := strconv.FormatInt(tUnix, 10) + "."
	for _, secret := range secrets {
		mac := hmac.New(sha512.New, []byte(secret))
		mac.Write([]byte(msg))
		mac.Write(body)
		expected := hex.EncodeToString(mac.Sum(nil))
		for _, sig := range sigs {
			if hmac.Equal([]byte(sig), []byte(expected)) {
				return kids[sig], true
			}
		}
	}
	return "", false
}

// NormalizeWebhook implements gateway.WebhookNormalizer.
func (a *Adapter) NormalizeWebhook(body []byte) (*gateway.NormalizedEvent, error) {
	var ev struct {
		Event string `json:"event"`
		Data  struct {
			ID        int64  `json:"id"`
			Reference string `json:"reference"`
			Amount    int64  `json:"amount"`
			Status    string `json:"status"`
			PaidAt    string `json:"paid_at"`
			Reason    string `json:"reason"`
			Customer  struct {
				Email string `json:"email"`
			} `json:"customer"`
			Authorization struct {
				SenderName string `json:"sender_name"`
				Narration  string `json:"narration"`
			} `json:"authorization"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, gateway.TerminalError(ProviderName, "normalize_webhook", "", "invalid payload")
	}
	eventID := ev.Data.Reference
	if ev.Data.ID != 0 {
		eventID = ev.Event + ":" + ev.Data.Reference
	}
	n := &gateway.NormalizedEvent{
		Provider: ProviderName, EventID: eventID, EventType: normalizeEventType(ev.Event),
		RawType: ev.Event, Reference: ev.Data.Reference, AmountKobo: ev.Data.Amount,
		Status: ev.Data.Status, Reason: ev.Data.Reason, Email: ev.Data.Customer.Email,
		SenderName: ev.Data.Authorization.SenderName, Narration: ev.Data.Authorization.Narration,
	}
	if ev.Data.PaidAt != "" {
		if ts, err := time.Parse(time.RFC3339, ev.Data.PaidAt); err == nil {
			n.PaidAt = &ts
		}
	}
	return n, nil
}

func normalizeEventType(raw string) string {
	switch raw {
	case "charge.success":
		return "deposit.success"
	case "transfer.success":
		return "transfer.success"
	case "transfer.failed":
		return "transfer.failed"
	case "transfer.reversed":
		return "transfer.reversed"
	default:
		return raw
	}
}

// CheckHealth implements gateway.HealthChecker with a cheap authenticated call.
func (a *Adapter) CheckHealth(ctx context.Context) error {
	if !a.client.Enabled() {
		return &gateway.ProviderError{Provider: ProviderName, Operation: "health", Kind: gateway.ErrUnavailable,
			Message: "paystack integration is not configured"}
	}
	if _, err := a.client.ListBanks(ctx); err != nil {
		return ProviderError("health", err)
	}
	return nil
}

var (
	_ gateway.Provider                  = (*Adapter)(nil)
	_ gateway.VirtualAccountProvisioner = (*Adapter)(nil)
	_ gateway.VirtualAccountVerifier    = (*Adapter)(nil)
	_ gateway.BankDirectory             = (*Adapter)(nil)
	_ gateway.BeneficiaryRegistrar      = (*Adapter)(nil)
	_ gateway.TransferService           = (*Adapter)(nil)
	_ gateway.TransactionService        = (*Adapter)(nil)
	_ gateway.WebhookVerifier           = (*Adapter)(nil)
	_ gateway.WebhookNormalizer         = (*Adapter)(nil)
	_ gateway.HealthChecker             = (*Adapter)(nil)
)
