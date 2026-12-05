// Package paystack is a minimal, typed Paystack API client covering the
// endpoints PaySplit uses: bank directory, account resolution, customers,
// dedicated virtual accounts, transfer recipients and transfers.
package paystack

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// APIError is a non-2xx response from Paystack.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("paystack: %d %s", e.StatusCode, e.Message)
}

// ErrDisabled is returned when no secret key is configured.
var ErrDisabled = errors.New("paystack: integration is not configured")

// Client talks to the Paystack API.
type Client struct {
	baseURL   string
	secretKey string
	http      *http.Client
}

// NewClient builds a Paystack client. An empty secret key leaves the client
// disabled; calls return ErrDisabled instead of fabricating success.
func NewClient(baseURL, secretKey string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	return &Client{
		baseURL:   strings.TrimRight(baseURL, "/"),
		secretKey: secretKey,
		http:      httpClient,
	}
}

// Enabled reports whether credentials are configured.
func (c *Client) Enabled() bool { return c != nil && c.secretKey != "" }

type envelope[T any] struct {
	Status  bool   `json:"status"`
	Message string `json:"message"`
	Data    T      `json:"data"`
}

func do[T any](ctx context.Context, c *Client, method, path string, query url.Values, body any) (*T, error) {
	if !c.Enabled() {
		return nil, ErrDisabled
	}
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("paystack: encode request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return nil, fmt.Errorf("paystack: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.secretKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("paystack: request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("paystack: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(raw))
		var e envelope[json.RawMessage]
		if json.Unmarshal(raw, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return nil, &APIError{StatusCode: resp.StatusCode, Message: msg}
	}
	var env envelope[T]
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("paystack: decode response: %w", err)
	}
	if !env.Status {
		return nil, &APIError{StatusCode: resp.StatusCode, Message: env.Message}
	}
	return &env.Data, nil
}

// Bank is a Paystack bank directory entry.
type Bank struct {
	Name    string `json:"name"`
	Code    string `json:"code"`
	Slug    string `json:"slug"`
	Country string `json:"country"`
}

// ListBanks fetches Nigerian banks.
func (c *Client) ListBanks(ctx context.Context) ([]Bank, error) {
	q := url.Values{}
	q.Set("country", "nigeria")
	q.Set("currency", "NGN")
	banks, err := do[[]Bank](ctx, c, http.MethodGet, "/bank", q, nil)
	if err != nil {
		return nil, err
	}
	return *banks, nil
}

// ResolvedAccount is the result of account-number resolution.
type ResolvedAccount struct {
	AccountNumber string `json:"account_number"`
	AccountName   string `json:"account_name"`
	BankID        *int64 `json:"bank_id,omitempty"`
}

// ResolveAccount verifies a NUBAN account number against a bank code.
func (c *Client) ResolveAccount(ctx context.Context, accountNumber, bankCode string) (*ResolvedAccount, error) {
	q := url.Values{}
	q.Set("account_number", accountNumber)
	q.Set("bank_code", bankCode)
	return do[ResolvedAccount](ctx, c, http.MethodGet, "/bank/resolve", q, nil)
}

// Customer is a Paystack customer.
type Customer struct {
	ID         int64  `json:"id"`
	Code       string `json:"customer_code"`
	Email      string `json:"email"`
	FirstName  string `json:"first_name"`
	LastName   string `json:"last_name"`
	Phone      string `json:"phone"`
	RiskAction string `json:"risk_action"`
}

// CreateCustomer creates a Paystack customer.
func (c *Client) CreateCustomer(ctx context.Context, email, firstName, lastName, phone string) (*Customer, error) {
	body := map[string]any{"email": email, "first_name": firstName, "last_name": lastName}
	if phone != "" {
		body["phone"] = phone
	}
	return do[Customer](ctx, c, http.MethodPost, "/customer", nil, body)
}

// DedicatedAccount is a Paystack dedicated virtual account.
type DedicatedAccount struct {
	ID            int64  `json:"id"`
	AccountNumber string `json:"account_number"`
	AccountName   string `json:"account_name"`
	BankName      string `json:"bank_name"`
	BankID        int64  `json:"bank_id"`
	CustomerCode  string `json:"customer_code"`
	Currency      string `json:"currency"`
	Active        bool   `json:"active"`
}

// CreateDedicatedAccount provisions a dedicated virtual account for a
// customer. Availability of specific banks depends on the Paystack account.
// When preferredBank is empty the field is omitted so Paystack chooses a bank.
func (c *Client) CreateDedicatedAccount(ctx context.Context, customerCode, preferredBank string) (*DedicatedAccount, error) {
	body := map[string]any{"customer": customerCode}
	if preferredBank = strings.TrimSpace(preferredBank); preferredBank != "" {
		body["preferred_bank"] = preferredBank
	}
	return do[DedicatedAccount](ctx, c, http.MethodPost, "/dedicated_account", nil, body)
}

// TransferRecipient is a reusable transfer destination.
type TransferRecipient struct {
	ID            int64  `json:"id"`
	RecipientCode string `json:"recipient_code"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Details       struct {
		AccountNumber string `json:"account_number"`
		BankCode      string `json:"bank_code"`
		BankName      string `json:"bank_name"`
	} `json:"details"`
}

// CreateTransferRecipient registers a NUBAN recipient.
func (c *Client) CreateTransferRecipient(ctx context.Context, name, accountNumber, bankCode string) (*TransferRecipient, error) {
	body := map[string]any{
		"type": "nuban", "name": name, "account_number": accountNumber,
		"bank_code": bankCode, "currency": "NGN",
	}
	return do[TransferRecipient](ctx, c, http.MethodPost, "/transferrecipient", nil, body)
}

// Transfer is a Paystack transfer resource.
type Transfer struct {
	ID            int64  `json:"id"`
	TransferCode  string `json:"transfer_code"`
	Reference     string `json:"reference"`
	Amount        int64  `json:"amount"`
	Status        string `json:"status"`
	Recipient     int64  `json:"recipient"`
	Reason        string `json:"reason"`
	FailureReason string `json:"failure_reason,omitempty"`
	CreatedAt     string `json:"createdAt"`
}

// InitiateTransfer sends money to a recipient. Amount is in kobo.
func (c *Client) InitiateTransfer(ctx context.Context, recipientCode string, amount int64, reason, reference string) (*Transfer, error) {
	body := map[string]any{
		"source": "balance", "amount": strconv.FormatInt(amount, 10),
		"recipient": recipientCode, "reason": reason, "reference": reference,
	}
	return do[Transfer](ctx, c, http.MethodPost, "/transfer", nil, body)
}

// VerifyTransfer fetches the current state of a transfer by reference.
func (c *Client) VerifyTransfer(ctx context.Context, reference string) (*Transfer, error) {
	return do[Transfer](ctx, c, http.MethodGet, "/transfer/verify/"+url.PathEscape(reference), nil, nil)
}

// Transaction is a Paystack collection transaction.
type Transaction struct {
	ID        int64  `json:"id"`
	Reference string `json:"reference"`
	Amount    int64  `json:"amount"`
	Status    string `json:"status"`
	Channel   string `json:"channel"`
	Currency  string `json:"currency"`
	Customer  struct {
		Email string `json:"email"`
	} `json:"customer"`
	Metadata json.RawMessage `json:"metadata"`
	PaidAt   string          `json:"paid_at"`
}

// VerifyTransaction fetches a collection transaction by reference.
func (c *Client) VerifyTransaction(ctx context.Context, reference string) (*Transaction, error) {
	return do[Transaction](ctx, c, http.MethodGet, "/transaction/verify/"+url.PathEscape(reference), nil, nil)
}

// VerifyWebhookSignature checks the x-paystack-signature header: hex
// HMAC-SHA512 of the raw request body keyed with the Paystack secret key.
func VerifyWebhookSignature(body []byte, signature, secret string) bool {
	if signature == "" || secret == "" {
		return false
	}
	mac := hmac.New(sha512.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(strings.ToLower(signature)), []byte(expected))
}

// SignWebhook produces the header value Paystack would send (used by the
// documented demo simulator, never in production code paths).
func SignWebhook(body []byte, secret string) string {
	mac := hmac.New(sha512.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
