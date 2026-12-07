// Command payout-audit inspects historical failed payouts for potentially
// ambiguous provider outcomes (for example a transfer that may have succeeded
// even though the local record says failed).
//
// It is strictly read-only: it never mutates payouts, intents, ledger entries
// or balances. Each line of output is a JSON report for manual review.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/logging"
	"github.com/Podugboch/PaySplit/internal/payment/paystack"
	"github.com/Podugboch/PaySplit/internal/payout"
)

type auditRow struct {
	PayoutID          string `json:"payout_id"`
	Reference         string `json:"reference"`
	Provider          string `json:"provider"`
	LocalStatus       string `json:"local_status"`
	ProviderReference string `json:"provider_reference,omitempty"`
	TransferCode      string `json:"transfer_code,omitempty"`
	ProviderStatus    string `json:"provider_status,omitempty"`
	PotentiallyWrong  bool   `json:"potentially_ambiguous"`
	Detail            string `json:"detail,omitempty"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "payout-audit:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logging.New(cfg.Env, os.Getenv("LOG_LEVEL"))
	ctx := context.Background()
	db, err := database.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns)
	if err != nil {
		return err
	}
	defer db.Close()
	log.Info("payout_audit_started", "read_only", true)

	repo := payout.NewRepository()
	items, err := repo.ListFailedForAudit(ctx, db.Pool, 500)
	if err != nil {
		return err
	}
	client := paystack.NewClient(cfg.PaystackBaseURL, cfg.PaystackSecretKey, nil)
	enc := json.NewEncoder(os.Stdout)
	for _, p := range items {
		row := auditRow{
			PayoutID: p.ID.String(), Reference: p.Reference, Provider: p.Provider, LocalStatus: p.Status,
		}
		if p.ProviderReference != nil {
			row.ProviderReference = *p.ProviderReference
		}
		if p.TransferCode != nil {
			row.TransferCode = *p.TransferCode
		}
		ref := p.Reference
		if row.ProviderReference != "" {
			ref = row.ProviderReference
		}
		if !client.Enabled() {
			row.PotentiallyWrong = true
			row.Detail = "provider not configured; outcome cannot be verified"
		} else if t, verr := client.VerifyTransfer(ctx, ref); verr != nil {
			row.PotentiallyWrong = true
			row.Detail = "provider lookup failed (" + errorClass(verr) + "); outcome cannot be ruled out"
		} else {
			row.ProviderStatus = t.Status
			row.PotentiallyWrong = t.Status == "success" || t.Status == "pending" || t.Status == "processing" || t.Status == "otp"
			if row.PotentiallyWrong {
				row.Detail = "provider may have transferred funds although the local payout is failed; manual review required"
			}
		}
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	return nil
}

func errorClass(err error) string {
	var apiErr *paystack.APIError
	switch {
	case errors.As(err, &apiErr):
		return fmt.Sprintf("paystack_status_%d", apiErr.StatusCode)
	case errors.Is(err, context.DeadlineExceeded):
		return "provider_timeout"
	default:
		return "provider_error"
	}
}
