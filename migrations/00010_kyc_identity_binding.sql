-- +goose Up
-- KYC identity ownership remediation: secure identity binding.
-- identifier_fingerprint is an HMAC-SHA256 (keyed with the dedicated
-- KYC_IDENTITY_HMAC_KEY secret, never an unkeyed hash) of the normalized
-- BVN/NIN, version-prefixed (e.g. 'v1:<hex>'). Historical rows keep ''
-- (masked-only legacy records are NEVER treated as securely bound and
-- require re-verification). verified_* columns snapshot the authoritative
-- demographics returned by the provider at verification time.
-- The partial unique index enforces one verified identity per
-- (provider, type, fingerprint) across ALL users at the database level;
-- same-user re-verification is handled by the service before finalizing.

ALTER TABLE kyc_verifications ADD COLUMN identifier_fingerprint text NOT NULL DEFAULT '';
ALTER TABLE kyc_verifications ADD COLUMN verified_first_name text NOT NULL DEFAULT '';
ALTER TABLE kyc_verifications ADD COLUMN verified_last_name text NOT NULL DEFAULT '';
ALTER TABLE kyc_verifications ADD COLUMN verified_dob text NOT NULL DEFAULT '';

CREATE UNIQUE INDEX kyc_verifications_identity_uidx
    ON kyc_verifications (provider, id_type, identifier_fingerprint)
    WHERE status = 'verified' AND identifier_fingerprint <> '';

-- +goose Down
DROP INDEX IF EXISTS kyc_verifications_identity_uidx;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS verified_dob;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS verified_last_name;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS verified_first_name;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS identifier_fingerprint;
