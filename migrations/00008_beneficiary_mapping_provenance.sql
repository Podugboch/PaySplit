-- +goose Up
-- Phase 5/6 remediation (F2): record HOW and WHEN a provider-specific
-- beneficiary bank mapping was verified. Additive only. verification_method
-- is a stable provenance string (e.g. 'recipient_registration',
-- 'monnify_name_enquiry+bank_list', 'beneficiary_details_changed');
-- verified_at is set only when status='verified'.

ALTER TABLE beneficiary_provider_mappings
    ADD COLUMN verification_method text NOT NULL DEFAULT '',
    ADD COLUMN verified_at timestamptz;

-- +goose Down
ALTER TABLE beneficiary_provider_mappings DROP COLUMN IF EXISTS verified_at;
ALTER TABLE beneficiary_provider_mappings DROP COLUMN IF EXISTS verification_method;
