-- +goose Up
-- Phase 5: multi-provider compatibility. Provider-issued collection account
-- references (Monnify accountReference) are stored per account so inbound
-- transfers can be attributed authoritatively. Additive only.

ALTER TABLE virtual_accounts
    ADD COLUMN provider_account_reference text;

CREATE UNIQUE INDEX virtual_accounts_provider_ref_uidx
    ON virtual_accounts (provider, provider_account_reference)
    WHERE provider_account_reference IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS virtual_accounts_provider_ref_uidx;
ALTER TABLE virtual_accounts DROP COLUMN IF EXISTS provider_account_reference;
