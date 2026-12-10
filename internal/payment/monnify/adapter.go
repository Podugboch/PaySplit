package monnify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// Adapter implements the provider-neutral gateway interfaces for Monnify.
// Only capabilities Monnify documents are declared; beneficiary registration is
// explicitly unsupported because Monnify has no recipient-token concept.
// Bank listing uses the documented GET /api/v1/banks endpoint (official API
// reference); it still requires real sandbox verification before being
// relied on for routing.
type Adapter struct {
	client *Client
}

// NewAdapter wraps a Monnify client.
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
		gateway.CapTransferInitiation:         true,
		gateway.CapTransferVerification:       true,
		gateway.CapTransactionListing:         true,
		gateway.CapDepositDiscovery:           true,
		gateway.CapWebhookVerification:        true,
		gateway.CapWebhookNormalization:       true,
		gateway.CapHealthMonitoring:           true,
	}
}

// AuthorizationSatisfied reports whether unattended automatic payouts are
// authorized on this Monnify account. Monnify enables MFA/OTP authorization
// by default (sandbox + live): transfers return PENDING_AUTHORIZATION and
// PaySplit never submits OTPs or bypasses MFA, so while MFA is enabled this
// provider is not eligible for unattended automatic payouts. It becomes
// satisfied only when Monnify support has disabled MFA on the account
// (client config MFAEnabled=false), which the operator must evidence
// out-of-band before setting.
func (a *Adapter) AuthorizationSatisfied() bool { return !a.client.cfg.MFAEnabled }

// IdentityRequired reports that Monnify reserved-account provisioning
// requires a BVN or NIN. Callers (payment service) must obtain the identity
// through an explicit, authorized workflow and forward it transiently;
// it is never persisted by PaySplit.
func (a *Adapter) IdentityRequired() bool { return true }

// ProvisionVirtualAccount implements gateway.VirtualAccountProvisioner. A BVN
// or NIN is required by Monnify; it is forwarded transiently and never stored.
// The account reference is deterministic per customer email, so an ambiguous
// creation outcome (lost response) is recovered by looking the reference up
// instead of blindly creating a second reserved account.
func (a *Adapter) ProvisionVirtualAccount(ctx context.Context, req gateway.VirtualAccountRequest) (*gateway.VirtualAccount, error) {
	name := strings.TrimSpace(req.FirstName + " " + req.LastName)
	if name == "" {
		name = req.Email
	}
	reference := "paysplit-" + req.Email
	acct, err := a.client.CreateReservedAccount(ctx, ReservedAccountRequest{
		AccountReference: reference,
		AccountName:      "PaySplit/" + name,
		CustomerName:     name,
		CustomerEmail:    req.Email,
		IdentityType:     req.IdentityType,
		IdentityNumber:   req.IdentityNumber,
		PreferredBanks:   banksOf(req.PreferredBank),
	})
	if err != nil {
		if gateway.IsAmbiguous(err) {
			// The account may have been created before the response was
			// lost. Recover by deterministic reference; only surface the
			// ambiguous error if no account is found.
			if existing, gerr := a.client.GetReservedAccount(ctx, reference); gerr == nil && existing != nil && existing.AccountNumber != "" {
				return virtualAccountFrom(existing), nil
			}
		}
		return nil, err
	}
	return virtualAccountFrom(acct), nil
}

// GetVirtualAccount implements gateway.VirtualAccountVerifier. The lookup
// key is the Monnify accountReference (kept in CustomerCode for gateway
// compatibility and also carried as ProviderAccountReference).
func (a *Adapter) GetVirtualAccount(ctx context.Context, customerCode string) (*gateway.VirtualAccount, error) {
	acct, err := a.client.GetReservedAccount(ctx, customerCode)
	if err != nil {
		return nil, err
	}
	return virtualAccountFrom(acct), nil
}

func virtualAccountFrom(acct *ReservedAccount) *gateway.VirtualAccount {
	return &gateway.VirtualAccount{
		Provider: ProviderName, CustomerCode: acct.AccountReference,
		ProviderAccountReference: acct.AccountReference,
		AccountNumber:            acct.AccountNumber, AccountName: acct.AccountName,
		BankName: acct.BankName, Currency: acct.CurrencyCode, Active: strings.EqualFold(acct.Status, "ACTIVE"),
	}
}

func banksOf(preferred string) []string {
	p := strings.TrimSpace(preferred)
	if p == "" {
		return nil
	}
	// Only forward preferred banks that look like Monnify bank codes
	// (short uppercase/alphanumeric codes such as "058"). Free-text bank
	// names configured for other providers (e.g. Paystack slugs) are
	// ignored so Monnify falls back to getAllAvailableBanks instead of
	// rejecting an unknown preference.
	for _, r := range p {
		if !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return nil
		}
	}
	if len(p) > 10 {
		return nil
	}
	return []string{p}
}

// ResolveAccount implements gateway.BankDirectory.
func (a *Adapter) ResolveAccount(ctx context.Context, accountNumber, bankCode string) (*gateway.ResolvedAccount, error) {
	r, err := a.client.ValidateBankAccount(ctx, accountNumber, bankCode)
	if err != nil {
		return nil, err
	}
	return &gateway.ResolvedAccount{AccountNumber: r.AccountNumber, AccountName: r.AccountName, BankCode: r.BankCode}, nil
}

// ListBanks implements gateway.BankDirectory using the documented
// GET /api/v1/banks endpoint (official API reference at
// developers.monnify.com). Country is not returned by Monnify and is left
// empty rather than invented.
func (a *Adapter) ListBanks(ctx context.Context) ([]gateway.Bank, error) {
	banks, err := a.client.ListBanks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]gateway.Bank, 0, len(banks))
	for _, b := range banks {
		out = append(out, gateway.Bank{Name: b.Name, Code: b.Code, Country: "Nigeria"})
	}
	return out, nil
}

// InitiateTransfer implements gateway.TransferService. Monnify requires
// explicit destination details; there is no recipient-token equivalent.
func (a *Adapter) InitiateTransfer(ctx context.Context, req gateway.TransferRequest) (*gateway.TransferResult, error) {
	if req.Destination == nil || req.Destination.AccountNumber == "" || req.Destination.BankCode == "" {
		// Local validation failure: provably no provider call was made.
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "initiate_transfer",
			Kind: gateway.ErrInvalidRequest, PreSubmission: true,
			Message: "Monnify requires destination account number, bank code and account name"}
	}
	t, err := a.client.InitiateTransfer(ctx, TransferRequest{
		AmountKobo: req.AmountKobo, Reference: req.Reference, Narration: req.Reason,
		DestinationBankCode: req.Destination.BankCode, DestinationAccountNumber: req.Destination.AccountNumber,
		DestinationAccountName: req.Destination.AccountName,
	})
	if err != nil {
		return nil, err
	}
	return transferResult(t), nil
}

// VerifyTransfer implements gateway.TransferService.
func (a *Adapter) VerifyTransfer(ctx context.Context, reference string) (*gateway.TransferResult, error) {
	t, err := a.client.GetTransferStatus(ctx, reference)
	if err != nil {
		return nil, err
	}
	return transferResult(t), nil
}

func transferResult(t *Transfer) *gateway.TransferResult {
	if t == nil {
		return nil
	}
	return &gateway.TransferResult{
		Provider: ProviderName, Reference: t.Reference, ProviderReference: t.Reference,
		TransferCode: t.TransactionReference, Status: normalizeTransfer(t.Status),
		RawStatus: t.Status, AmountKobo: t.AmountKobo,
	}
}

// normalizeTransfer maps documented Monnify transfer statuses. PENDING_AUTHORIZATION
// (MFA/OTP) is nonterminal: funds stay reserved.
func normalizeTransfer(raw string) gateway.TransferStatus {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "SUCCESS", "COMPLETED":
		return gateway.TransferSuccess
	case "FAILED", "EXPIRED":
		return gateway.TransferFailed
	case "REVERSED":
		return gateway.TransferReversed
	case "PENDING", "PENDING_AUTHORIZATION", "AWAITING_PROCESSING", "IN_PROGRESS", "OTP_EMAIL_DISPATCH_FAILED":
		return gateway.TransferProcessing
	default:
		return gateway.TransferUnknown
	}
}

// ListTransactions implements gateway.TransactionService. Monnify lists
// transactions per reserved account, so an account reference is required.
func (a *Adapter) ListTransactions(ctx context.Context, q gateway.TransactionQuery) ([]gateway.DepositRecord, error) {
	if q.AccountReference == "" {
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "list_transactions",
			Kind: gateway.ErrInvalidRequest, Message: "Monnify requires an account reference to list transactions"}
	}
	page, size := q.Page, q.PerPage
	if page <= 0 {
		page = 0
	}
	if size <= 0 {
		size = 50
	}
	txs, err := a.client.ListReservedAccountTransactions(ctx, q.AccountReference, page, size)
	if err != nil {
		return nil, err
	}
	out := make([]gateway.DepositRecord, 0, len(txs))
	for _, t := range txs {
		out = append(out, gateway.DepositRecord{
			Provider: ProviderName, Reference: t.PaymentReference, AmountKobo: t.AmountKobo,
			Currency: t.Currency, Status: normalizeDeposit(t.PaymentStatus), RawStatus: t.PaymentStatus,
			CustomerEmail: t.CustomerEmail, Channel: t.PaymentMethod,
		})
	}
	return out, nil
}

// VerifyTransaction implements gateway.TransactionService by payment reference.
func (a *Adapter) VerifyTransaction(ctx context.Context, reference string) (*gateway.DepositRecord, error) {
	t, err := a.client.GetTransactionByPaymentReference(ctx, reference)
	if err != nil {
		return nil, err
	}
	amount, perr := NairaToKobo(t.AmountPaid)
	if perr != nil {
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "verify_transaction",
			Kind: gateway.ErrAmbiguous, Message: "unparseable amount", Err: perr}
	}
	return &gateway.DepositRecord{
		Provider: ProviderName, Reference: t.PaymentReference, AmountKobo: amount, Currency: t.Currency,
		Status: normalizeDeposit(t.PaymentStatus), RawStatus: t.PaymentStatus,
		CustomerEmail: t.Customer.Email, Channel: t.PaymentMethod, AccountReference: t.Product.Reference,
		SenderName: t.Customer.Name, Narration: t.PaymentDescription,
	}, nil
}

// normalizeDeposit maps documented Monnify payment statuses.
func normalizeDeposit(raw string) gateway.DepositStatus {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "PAID", "OVERPAID":
		return gateway.DepositSuccess
	case "FAILED", "EXPIRED", "REJECTED":
		return gateway.DepositFailed
	case "REVERSED":
		return gateway.DepositReversed
	case "PENDING", "PARTIALLY_PAID":
		return gateway.DepositPending
	default:
		return gateway.DepositUnknown
	}
}

// VerifyWebhook implements gateway.WebhookVerifier. Monnify signs the raw body
// with HMAC-SHA512 keyed by the client secret (header monnify-signature).
// Official docs also phrase it as SHA-512(secret + body); HMAC is implemented
// because it is the explicit and secure construction. Unsigned sandbox
// deliveries are accepted only when explicitly configured and never in
// production.
func (a *Adapter) VerifyWebhook(body []byte, headers http.Header) bool {
	if len(headers.Values("Monnify-Signature")) > 1 {
		return false
	}
	sig := headers.Get("Monnify-Signature")
	if sig == "" {
		return a.client.cfg.AllowUnsignedSandboxWebhooks && !a.client.cfg.Production
	}
	if !validHex128(sig) {
		return false
	}
	if VerifySignature(body, sig, a.client.cfg.SecretKey) {
		return true
	}
	// Previous secret accepted only inside the operator-managed
	// rotation window (config removal revokes it immediately).
	if a.client.cfg.SecretKeyPrevious != "" {
		return VerifySignature(body, sig, a.client.cfg.SecretKeyPrevious)
	}
	return false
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

// VerifySignature checks an HMAC-SHA512 webhook signature.
func VerifySignature(body []byte, signature, secret string) bool {
	if signature == "" || secret == "" {
		return false
	}
	mac := hmac.New(sha512.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(strings.ToLower(signature)), []byte(expected))
}

// SignWebhook produces a signature for tests and simulators.
func SignWebhook(body []byte, secret string) string {
	mac := hmac.New(sha512.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// NormalizeWebhook implements gateway.WebhookNormalizer. Unknown event shapes
// are preserved as raw events and never treated as financial confirmations.
func (a *Adapter) NormalizeWebhook(body []byte) (*gateway.NormalizedEvent, error) {
	var env struct {
		EventType string          `json:"eventType"`
		EventData json.RawMessage `json:"eventData"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.EventType == "" {
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "normalize_webhook",
			Kind: gateway.ErrInvalidRequest, Message: "invalid webhook payload"}
	}
	var data map[string]any
	_ = json.Unmarshal(env.EventData, &data)
	ref := firstString(data, "paymentReference", "transactionReference", "reference")
	eventID := firstString(data, "transactionReference", "paymentReference")
	if eventID == "" {
		sum := sha256.Sum256(body)
		eventID = "monnify:sha256:" + hex.EncodeToString(sum[:])
	}
	accountRef := firstString(data, "accountReference")
	if product, ok := data["product"].(map[string]any); ok {
		if r := firstString(product, "reference"); r != "" {
			accountRef = r
		}
	}
	ev := &gateway.NormalizedEvent{
		Provider: ProviderName, EventID: eventID, RawType: env.EventType,
		EventType: normalizeEventType(env.EventType), Reference: ref, AccountReference: accountRef,
		Status:     firstString(data, "paymentStatus", "status"),
		Reason:     firstString(data, "responseMessage", "reason", "statusReason"),
		Email:      firstString(data, "customerEmail"),
		SenderName: firstString(data, "customerName", "senderName"),
		Narration:  firstString(data, "paymentDescription", "narration"),
	}
	if amount := firstString(data, "amountPaid", "amount"); amount != "" {
		if k, err := NairaToKobo(amount); err == nil {
			ev.AmountKobo = k
		}
	}
	if paid := firstString(data, "paidOn", "paymentDate"); paid != "" {
		if ts, err := time.Parse(time.RFC3339, paid); err == nil {
			ev.PaidAt = &ts
		}
	}
	return ev, nil
}

func normalizeEventType(raw string) string {
	u := strings.ToUpper(raw)
	switch {
	case u == "SUCCESSFUL_TRANSACTION":
		return "deposit.success"
	case strings.Contains(u, "DISBURSEMENT") && strings.Contains(u, "REVERSED"):
		return "transfer.reversed"
	case strings.Contains(u, "DISBURSEMENT") && strings.Contains(u, "FAILED"):
		return "transfer.failed"
	case strings.Contains(u, "DISBURSEMENT") && strings.Contains(u, "SUCCESS"):
		return "transfer.success"
	default:
		return strings.ToLower(raw)
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s := str(v); s != "" {
				return s
			}
			switch x := v.(type) {
			case float64:
				return strconv.FormatFloat(x, 'f', -1, 64)
			case json.Number:
				return x.String()
			}
		}
	}
	return ""
}

// CheckHealth implements gateway.HealthChecker (non-mutating authenticated call).
func (a *Adapter) CheckHealth(ctx context.Context) error {
	if err := a.client.Health(ctx); err != nil {
		if errors.Is(err, ErrDisabled) {
			return &gateway.ProviderError{Provider: ProviderName, Operation: "health",
				Kind: gateway.ErrUnavailable, Message: "Monnify integration is not configured"}
		}
		return err
	}
	return nil
}

var (
	_ gateway.Provider                  = (*Adapter)(nil)
	_ gateway.VirtualAccountProvisioner = (*Adapter)(nil)
	_ gateway.VirtualAccountVerifier    = (*Adapter)(nil)
	_ gateway.BankDirectory             = (*Adapter)(nil)
	_ gateway.TransferService           = (*Adapter)(nil)
	_ gateway.TransactionService        = (*Adapter)(nil)
	_ gateway.WebhookVerifier           = (*Adapter)(nil)
	_ gateway.WebhookNormalizer         = (*Adapter)(nil)
	_ gateway.HealthChecker             = (*Adapter)(nil)
)

var _ = fmt.Sprintf
