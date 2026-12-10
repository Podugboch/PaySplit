// Package monnify integrates the Monnify payment provider through PaySplit's
// provider-neutral gateway. Endpoint paths follow Monnify's official Go wrapper
// (github.com/Monnify/Monnify-Go-Wrapper) and the official documentation at
// developers.monnify.com. Amounts are converted exactly between kobo and naira.
package monnify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/gateway"
)

// ProviderName is the stable identifier stored on financial rows.
const ProviderName = "monnify"

// SandboxBaseURL is the documented sandbox host. Live is https://api.monnify.com.
const SandboxBaseURL = "https://sandbox.monnify.com"

// Documented endpoint paths (from Monnify's official Go wrapper constants).
const (
	loginPath                = "/api/v1/auth/login"
	reservedAccountsPath     = "/api/v2/bank-transfer/reserved-accounts"
	reservedAccountByRefPath = "/api/v2/bank-transfer/reserved-accounts/%s"
	reservedAccountTxPath    = "/api/v1/bank-transfer/reserved-accounts/transactions?accountReference=%s&page=%d&size=%d"
	singleTransferPath       = "/api/v2/disbursements/single"
	singleTransferStatusPath = "/api/v2/disbursements/single/summary?reference=%s"
	singleTransferListPath   = "/api/v2/disbursements/single/transactions?pageSize=%d&pageNo=%d"
	// Name enquiry moved v1 -> v2 (official changelog 2026-07-02; the v1
	// endpoint returns a deprecation error in the real sandbox).
	validateAccountPath = "/api/v2/disbursements/account/validate?accountNumber=%s&bankCode=%s"
	// Official API reference (developers.monnify.com): GET /api/v1/banks
	// (Bearer) returns all banks supported for collections and disbursements.
	bankListPath = "/api/v1/banks"
	// Official: GET /api/v2/disbursements/wallet-balance?accountNumber=…
	// (Bearer) returns availableBalance/ledgerBalance for the wallet.
	walletBalancePath       = "/api/v2/disbursements/wallet-balance?accountNumber=%s"
	transactionByPaymentRef = "/api/v2/merchant/transactions/query?paymentReference=%s"
	transactionByReference  = "/api/v2/transactions/%s"
)

// Config holds Monnify credentials. Secrets are never logged.
type Config struct {
	BaseURL             string
	APIKey              string
	SecretKey           string
	SecretKeyPrevious   string // previous secret accepted only for webhook verification during rotation
	ContractCode        string
	SourceAccountNumber string
	HTTPClient          *http.Client
	// AllowUnsignedSandboxWebhooks permits unsigned sandbox deliveries. It is
	// refused in production and defaults to false.
	AllowUnsignedSandboxWebhooks bool
	Production                   bool
	// MFAEnabled records whether Monnify MFA/OTP authorization is enabled
	// on the merchant account (enabled by default by Monnify in sandbox and
	// live; can be disabled only by Monnify support). PaySplit never
	// submits OTPs: while MFA is enabled Monnify is NOT an unattended
	// automatic payout provider, and routing must treat it as such.
	MFAEnabled bool
}

// Client calls the Monnify REST API.
type Client struct {
	cfg  Config
	http *http.Client

	mu       sync.Mutex
	token    string
	expireAt time.Time
}

// NewClient builds a Monnify client. Empty credentials leave it disabled.
func NewClient(cfg Config) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = SandboxBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	return &Client{cfg: cfg, http: hc}
}

// Enabled reports whether the required credentials are configured.
func (c *Client) Enabled() bool {
	return c != nil && c.cfg.APIKey != "" && c.cfg.SecretKey != ""
}

// ErrDisabled is returned when credentials are missing.
var ErrDisabled = errors.New("monnify: integration is not configured")

// APIError is a non-success Monnify response.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

// Error implements error.
func (e *APIError) Error() string {
	return fmt.Sprintf("monnify: %d %s %s", e.StatusCode, e.Code, e.Message)
}

type envelope struct {
	RequestSuccessful bool            `json:"requestSuccessful"`
	ResponseMessage   string          `json:"responseMessage"`
	ResponseCode      string          `json:"responseCode"`
	ResponseBody      json.RawMessage `json:"responseBody"`
}

// login obtains a bearer token (valid one hour per documentation).
func (c *Client) login(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expireAt) {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+loginPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.cfg.APIKey+":"+c.cfg.SecretKey)))
	resp, err := c.http.Do(req)
	if err != nil {
		return gateway.TransportError(ProviderName, "authenticate", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return gateway.HTTPError(ProviderName, "authenticate", resp.StatusCode, "", "authentication failed")
	}
	var env struct {
		ResponseBody struct {
			AccessToken string `json:"accessToken"`
			ExpiresIn   int64  `json:"expiresIn"`
		} `json:"responseBody"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.ResponseBody.AccessToken == "" {
		return &gateway.ProviderError{Provider: ProviderName, Operation: "authenticate",
			Kind: gateway.ErrAuthentication, Message: "invalid authentication response"}
	}
	c.token = env.ResponseBody.AccessToken
	ttl := time.Duration(env.ResponseBody.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	// Refresh a minute early to avoid using an expired token.
	c.expireAt = time.Now().Add(ttl - time.Minute)
	return nil
}

// do performs an authenticated request and decodes responseBody into out.
func (c *Client) do(ctx context.Context, op, method, path string, body any, out any) error {
	if !c.Enabled() {
		return &gateway.ProviderError{Provider: ProviderName, Operation: op,
			Kind: gateway.ErrUnavailable, Message: "Monnify integration is not configured", Err: ErrDisabled}
	}
	if err := c.login(ctx); err != nil {
		return err
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("monnify: encode request: %w", err)
		}
	}
	for refresh := 0; refresh < 2; refresh++ {
		req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.currentToken())
		resp, err := c.http.Do(req)
		if err != nil {
			return gateway.TransportError(ProviderName, op, err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized && refresh == 0 {
			c.invalidate()
			if err := c.login(ctx); err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			pe := gateway.HTTPError(ProviderName, op, resp.StatusCode, "", messageOf(raw))
			pe.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
			return pe
		}
		var env envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return &gateway.ProviderError{Provider: ProviderName, Operation: op,
				Kind: gateway.ErrAmbiguous, Message: "invalid JSON response", Err: err}
		}
		if !env.RequestSuccessful {
			// Classify by the documented Monnify responseCode, never by
			// message substrings. Only codes whose documented semantics are
			// an authoritative pre-execution rejection are terminal-class;
			// every unrecognized code defaults to AMBIGUOUS because the
			// request may have reached the provider and executed (the
			// caller must verify by reference through the same provider
			// and must never fail over on this outcome).
			//   D04 = insufficient wallet balance (documented)
			//   D06 = live IP not whitelisted (documented rejection)
			// D05 (reference already used) and D07 (duplicate amount) are
			// deliberately NOT listed: a prior submission may exist.
			kind := gateway.ErrAmbiguous
			switch env.ResponseCode {
			case "D04":
				kind = gateway.ErrInsufficientFunding
			case "D06":
				kind = gateway.ErrInvalidRequest
			}
			return &gateway.ProviderError{Provider: ProviderName, Operation: op,
				Kind: kind, RawStatus: env.ResponseCode, Message: env.ResponseMessage}
		}
		if out != nil && len(env.ResponseBody) > 0 {
			if err := json.Unmarshal(env.ResponseBody, out); err != nil {
				return &gateway.ProviderError{Provider: ProviderName, Operation: op,
					Kind: gateway.ErrAmbiguous, Message: "invalid response body", Err: err}
			}
		}
		return nil
	}
	return &gateway.ProviderError{Provider: ProviderName, Operation: op, Kind: gateway.ErrAuthentication,
		Message: "authentication rejected"}
}

func (c *Client) currentToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

func (c *Client) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token, c.expireAt = "", time.Time{}
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func messageOf(raw []byte) string {
	var env envelope
	if json.Unmarshal(raw, &env) == nil && env.ResponseMessage != "" {
		return env.ResponseMessage
	}
	return "provider rejected the request"
}

// KoboToNaira renders kobo as an exact naira decimal string.
func KoboToNaira(kobo int64) string {
	sign := ""
	if kobo < 0 {
		sign, kobo = "-", -kobo
	}
	return fmt.Sprintf("%s%d.%02d", sign, kobo/100, kobo%100)
}

// NairaToKobo parses a decimal naira amount exactly into kobo.
func NairaToKobo(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("monnify: empty amount")
	}
	parts := strings.SplitN(s, ".", 2)
	whole, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("monnify: invalid amount: %w", err)
	}
	var frac int64
	if len(parts) == 2 {
		f := (parts[1] + "00")[:2]
		frac, err = strconv.ParseInt(f, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("monnify: invalid amount: %w", err)
		}
	}
	return whole*100 + frac, nil
}

func nairaJSON(kobo int64) json.Number { return json.Number(KoboToNaira(kobo)) }

// ValidateBankAccount resolves an account (documented name enquiry endpoint).
func (c *Client) ValidateBankAccount(ctx context.Context, accountNumber, bankCode string) (*ResolvedAccount, error) {
	var out struct {
		AccountNumber string `json:"accountNumber"`
		AccountName   string `json:"accountName"`
		BankCode      string `json:"bankCode"`
	}
	if err := c.do(ctx, "validate_account", http.MethodGet,
		fmt.Sprintf(validateAccountPath, url.QueryEscape(accountNumber), url.QueryEscape(bankCode)), nil, &out); err != nil {
		return nil, err
	}
	return &ResolvedAccount{AccountNumber: out.AccountNumber, AccountName: out.AccountName, BankCode: out.BankCode}, nil
}

// ResolvedAccount is a validated destination account.
type ResolvedAccount struct {
	AccountNumber string
	AccountName   string
	BankCode      string
}

// ReservedAccountRequest creates a customer reserved (virtual) account.
// IdentityNumber (BVN or NIN) is required by Monnify; it is sent but never
// stored or logged by PaySplit.
type ReservedAccountRequest struct {
	AccountReference string
	AccountName      string
	CustomerName     string
	CustomerEmail    string
	IdentityType     string // "bvn" or "nin"
	IdentityNumber   string
	PreferredBanks   []string
}

// ReservedAccount is a provisioned collection account.
type ReservedAccount struct {
	AccountReference string
	AccountNumber    string
	AccountName      string
	BankName         string
	BankCode         string
	CurrencyCode     string
	Status           string
	CustomerEmail    string
}

// CreateReservedAccount provisions a reserved account.
func (c *Client) CreateReservedAccount(ctx context.Context, req ReservedAccountRequest) (*ReservedAccount, error) {
	body := map[string]any{
		"accountReference": req.AccountReference,
		"accountName":      req.AccountName,
		"customerName":     req.CustomerName,
		"customerEmail":    req.CustomerEmail,
		"contractCode":     c.cfg.ContractCode,
		"currencyCode":     "NGN",
	}
	if len(req.PreferredBanks) > 0 {
		body["preferredBanks"] = req.PreferredBanks
	} else {
		body["getAllAvailableBanks"] = true
	}
	switch strings.ToLower(req.IdentityType) {
	case "bvn":
		body["bvn"] = req.IdentityNumber
	case "nin":
		body["nin"] = req.IdentityNumber
	default:
		// Local validation failure: provably no provider call was made.
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "create_reserved_account",
			Kind: gateway.ErrInvalidRequest, PreSubmission: true,
			Message: "Monnify requires a BVN or NIN to reserve an account"}
	}
	var out reservedAccountBody
	if err := c.do(ctx, "create_reserved_account", http.MethodPost, reservedAccountsPath, body, &out); err != nil {
		return nil, err
	}
	return out.toAccount(), nil
}

// GetReservedAccount fetches a reserved account by account reference.
func (c *Client) GetReservedAccount(ctx context.Context, accountReference string) (*ReservedAccount, error) {
	var out reservedAccountBody
	if err := c.do(ctx, "get_reserved_account", http.MethodGet,
		fmt.Sprintf(reservedAccountByRefPath, url.PathEscape(accountReference)), nil, &out); err != nil {
		return nil, err
	}
	return out.toAccount(), nil
}

type reservedAccountBody struct {
	ContractCode     string `json:"contractCode"`
	AccountReference string `json:"accountReference"`
	AccountName      string `json:"accountName"`
	CurrencyCode     string `json:"currencyCode"`
	CustomerEmail    string `json:"customerEmail"`
	AccountNumber    string `json:"accountNumber"`
	BankName         string `json:"bankName"`
	BankCode         string `json:"bankCode"`
	Status           string `json:"status"`
	// Real sandbox responses nest issued accounts here (verified against
	// sandbox.monnify.com): accounts[{accountName,accountNumber,bankCode,bankName}].
	Accounts []struct {
		AccountName   string `json:"accountName"`
		AccountNumber string `json:"accountNumber"`
		BankCode      string `json:"bankCode"`
		BankName      string `json:"bankName"`
	} `json:"accounts"`
}

func (b reservedAccountBody) toAccount() *ReservedAccount {
	acct := ReservedAccount{AccountReference: b.AccountReference, AccountNumber: b.AccountNumber,
		AccountName: b.AccountName, BankName: b.BankName, BankCode: b.BankCode,
		CurrencyCode: b.CurrencyCode, Status: b.Status, CustomerEmail: b.CustomerEmail}
	if acct.AccountNumber == "" && len(b.Accounts) > 0 {
		acct.AccountNumber = b.Accounts[0].AccountNumber
		acct.BankName = b.Accounts[0].BankName
		acct.BankCode = b.Accounts[0].BankCode
		if acct.AccountName == "" {
			acct.AccountName = b.Accounts[0].AccountName
		}
	}
	return &acct
}

// ReservedAccountTransaction is one transaction on a reserved account.
type ReservedAccountTransaction struct {
	TransactionReference string
	PaymentReference     string
	AmountKobo           int64
	PaymentStatus        string
	PaymentMethod        string
	PaidOn               string
	Currency             string
	CustomerEmail        string
}

// ListReservedAccountTransactions lists transactions for one reserved account.
func (c *Client) ListReservedAccountTransactions(ctx context.Context, accountReference string, page, size int) ([]ReservedAccountTransaction, error) {
	var out struct {
		Content []map[string]any `json:"content"`
	}
	if err := c.do(ctx, "list_reserved_account_transactions", http.MethodGet,
		fmt.Sprintf(reservedAccountTxPath, url.QueryEscape(accountReference), page, size), nil, &out); err != nil {
		return nil, err
	}
	res := make([]ReservedAccountTransaction, 0, len(out.Content))
	for _, m := range out.Content {
		tx := ReservedAccountTransaction{
			TransactionReference: str(m["transactionReference"]),
			PaymentReference:     str(m["paymentReference"]),
			PaymentStatus:        str(m["paymentStatus"]),
			PaymentMethod:        str(m["paymentMethod"]),
			PaidOn:               str(m["paidOn"]),
			Currency:             str(m["currency"]),
			CustomerEmail:        str(m["customer"]),
		}
		amount := str(m["amountPaid"])
		if amount == "" {
			amount = str(m["amount"])
		}
		if k, err := NairaToKobo(amount); err == nil {
			tx.AmountKobo = k
		}
		res = append(res, tx)
	}
	return res, nil
}

type transactionStatus struct {
	TransactionReference string `json:"transactionReference"`
	PaymentReference     string `json:"paymentReference"`
	AmountPaid           string `json:"amountPaid"`
	TotalPayable         string `json:"totalPayable"`
	SettlementAmount     string `json:"settlementAmount"`
	PaidOn               string `json:"paidOn"`
	PaymentStatus        string `json:"paymentStatus"`
	PaymentDescription   string `json:"paymentDescription"`
	Currency             string `json:"currency"`
	PaymentMethod        string `json:"paymentMethod"`
	Product              struct {
		Type      string `json:"type"`
		Reference string `json:"reference"`
	} `json:"product"`
	Customer struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"customer"`
	AccountDetails any `json:"accountDetails"`
}

// GetTransactionByPaymentReference queries a transaction by our reference.
func (c *Client) GetTransactionByPaymentReference(ctx context.Context, paymentReference string) (*transactionStatus, error) {
	var out transactionStatus
	if err := c.do(ctx, "query_transaction", http.MethodGet,
		fmt.Sprintf(transactionByPaymentRef, url.QueryEscape(paymentReference)), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTransactionByReference queries a transaction by Monnify's reference.
func (c *Client) GetTransactionByReference(ctx context.Context, transactionReference string) (*transactionStatus, error) {
	var out transactionStatus
	if err := c.do(ctx, "query_transaction", http.MethodGet,
		fmt.Sprintf(transactionByReference, url.PathEscape(transactionReference)), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TransferRequest initiates a single transfer. Amount is in kobo and is
// rendered exactly in naira.
type TransferRequest struct {
	AmountKobo               int64
	Reference                string
	Narration                string
	DestinationBankCode      string
	DestinationAccountNumber string
	DestinationAccountName   string
	SourceAccountNumber      string
}

// Transfer is a Monnify transfer result.
type Transfer struct {
	Reference              string
	AmountKobo             int64
	Status                 string
	TransactionReference   string
	DestinationAccountName string
	DestinationBankName    string
}

// InitiateTransfer sends a single transfer.
func (c *Client) InitiateTransfer(ctx context.Context, req TransferRequest) (*Transfer, error) {
	source := req.SourceAccountNumber
	if source == "" {
		source = c.cfg.SourceAccountNumber
	}
	if source == "" {
		// Local validation failure: provably no provider call was made.
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "initiate_transfer",
			Kind: gateway.ErrInvalidRequest, PreSubmission: true,
			Message: "MONNIFY_SOURCE_ACCOUNT_NUMBER is required"}
	}
	body := map[string]any{
		"amount":                   nairaJSON(req.AmountKobo),
		"reference":                req.Reference,
		"narration":                req.Narration,
		"destinationBankCode":      req.DestinationBankCode,
		"destinationAccountNumber": req.DestinationAccountNumber,
		"destinationAccountName":   req.DestinationAccountName,
		"currency":                 "NGN",
		"sourceAccountNumber":      source,
	}
	var out struct {
		Amount                 json.Number `json:"amount"`
		Reference              string      `json:"reference"`
		Status                 string      `json:"status"`
		TransactionReference   string      `json:"transactionReference"`
		DestinationAccountName string      `json:"destinationAccountName"`
		DestinationBankName    string      `json:"destinationBankName"`
	}
	if err := c.do(ctx, "initiate_transfer", http.MethodPost, singleTransferPath, body, &out); err != nil {
		return nil, err
	}
	kobo, _ := NairaToKobo(out.Amount.String())
	return &Transfer{Reference: out.Reference, AmountKobo: kobo, Status: out.Status,
		TransactionReference: out.TransactionReference, DestinationAccountName: out.DestinationAccountName,
		DestinationBankName: out.DestinationBankName}, nil
}

// GetTransferStatus fetches a transfer by reference.
func (c *Client) GetTransferStatus(ctx context.Context, reference string) (*Transfer, error) {
	var out struct {
		Amount                 int    `json:"amount"`
		Reference              string `json:"reference"`
		Status                 string `json:"status"`
		TransactionReference   string `json:"transactionReference"`
		DestinationAccountName string `json:"destinationAccountName"`
		DestinationBankName    string `json:"destinationBankName"`
	}
	if err := c.do(ctx, "get_transfer_status", http.MethodGet,
		fmt.Sprintf(singleTransferStatusPath, url.QueryEscape(reference)), nil, &out); err != nil {
		return nil, err
	}
	return &Transfer{Reference: out.Reference, AmountKobo: int64(out.Amount) * 100, Status: out.Status,
		TransactionReference: out.TransactionReference, DestinationAccountName: out.DestinationAccountName,
		DestinationBankName: out.DestinationBankName}, nil
}

// ListTransfers lists single transfers.
func (c *Client) ListTransfers(ctx context.Context, page, size int) ([]Transfer, error) {
	var out struct {
		Content []struct {
			Reference            string `json:"reference"`
			Amount               int    `json:"amount"`
			Status               string `json:"status"`
			TransactionReference string `json:"transactionReference"`
		} `json:"content"`
	}
	if err := c.do(ctx, "list_transfers", http.MethodGet,
		fmt.Sprintf(singleTransferListPath, size, page), nil, &out); err != nil {
		return nil, err
	}
	res := make([]Transfer, 0, len(out.Content))
	for _, t := range out.Content {
		res = append(res, Transfer{Reference: t.Reference, AmountKobo: int64(t.Amount) * 100,
			Status: t.Status, TransactionReference: t.TransactionReference})
	}
	return res, nil
}

// Bank is one entry of the documented bank list.
type Bank struct {
	Name string
	Code string
}

// ListBanks returns all banks supported by Monnify for collections and
// disbursements (documented GET /api/v1/banks, Bearer-authenticated).
func (c *Client) ListBanks(ctx context.Context) ([]Bank, error) {
	var out []struct {
		Name string `json:"name"`
		Code string `json:"code"`
	}
	if err := c.do(ctx, "list_banks", http.MethodGet, bankListPath, nil, &out); err != nil {
		return nil, err
	}
	banks := make([]Bank, 0, len(out))
	for _, b := range out {
		if b.Code != "" {
			banks = append(banks, Bank{Name: b.Name, Code: b.Code})
		}
	}
	return banks, nil
}

// WalletBalance is the documented disbursement wallet balance response.
type WalletBalance struct {
	AvailableKobo int64
	LedgerKobo    int64
	Currency      string
	AccountNumber string
}

// GetWalletBalance retrieves the available balance of the merchant's
// Monnify disbursement wallet (documented GET
// /api/v2/disbursements/wallet-balance). Amounts are parsed exactly from
// the naira decimal representation.
func (c *Client) GetWalletBalance(ctx context.Context, accountNumber string) (*WalletBalance, error) {
	if accountNumber == "" {
		accountNumber = c.cfg.SourceAccountNumber
	}
	if accountNumber == "" {
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "wallet_balance",
			Kind: gateway.ErrInvalidRequest, Message: "MONNIFY_SOURCE_ACCOUNT_NUMBER is required for wallet balance"}
	}
	var out struct {
		AvailableBalance json.Number `json:"availableBalance"`
		LedgerBalance    json.Number `json:"ledgerBalance"`
		AccountNumber    string      `json:"accountNumber"`
		Currency         string      `json:"currency"`
	}
	if err := c.do(ctx, "wallet_balance", http.MethodGet,
		fmt.Sprintf(walletBalancePath, url.QueryEscape(accountNumber)), nil, &out); err != nil {
		return nil, err
	}
	avail, err := NairaToKobo(out.AvailableBalance.String())
	if err != nil {
		return nil, &gateway.ProviderError{Provider: ProviderName, Operation: "wallet_balance",
			Kind: gateway.ErrAmbiguous, Message: "unparseable available balance", Err: err}
	}
	ledger, _ := NairaToKobo(out.LedgerBalance.String())
	cur := out.Currency
	if cur == "" {
		cur = "NGN"
	}
	return &WalletBalance{AvailableKobo: avail, LedgerKobo: ledger, Currency: cur, AccountNumber: out.AccountNumber}, nil
}

// Health performs an authenticated, non-mutating login check.
func (c *Client) Health(ctx context.Context) error {
	if !c.Enabled() {
		return ErrDisabled
	}
	return c.login(ctx)
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		if s, ok := x["email"].(string); ok {
			return s
		}
		return ""
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}
