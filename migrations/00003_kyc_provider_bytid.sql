-- +goose Up
-- KYC provider migration: Dojah -> Bytid.
-- Provider-neutral outcome columns for the new provider; new rows default to
-- 'bytid'. Existing verification rows (including historical 'dojah' rows),
-- users and all financial records are preserved untouched.

ALTER TABLE kyc_verifications ALTER COLUMN provider SET DEFAULT 'bytid';

ALTER TABLE kyc_verifications ADD COLUMN provider_verification_id text;
ALTER TABLE kyc_verifications ADD COLUMN face_match_status text
    CHECK (face_match_status IS NULL OR face_match_status IN ('matched', 'not_matched', 'unavailable'));
ALTER TABLE kyc_verifications ADD COLUMN liveness_status text
    CHECK (liveness_status IS NULL OR liveness_status IN ('pending', 'passed', 'failed', 'expired', 'not_checked'));

COMMENT ON COLUMN kyc_verifications.provider IS 'KYC provider (bytid for new rows; historical rows keep their original provider)';
COMMENT ON COLUMN kyc_verifications.provider_verification_id IS 'Provider verification id (Bytid verification or liveness session id)';
COMMENT ON COLUMN kyc_verifications.face_match_status IS 'Bytid face_match.status: matched | not_matched | unavailable';
COMMENT ON COLUMN kyc_verifications.liveness_status IS 'Liveness outcome: passed | failed | expired | pending | not_checked';

-- +goose Down
-- Reverses only the schema changes above. Existing rows keep their provider
-- values (including 'bytid' rows created while the new default was active).
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS liveness_status;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS face_match_status;
ALTER TABLE kyc_verifications DROP COLUMN IF EXISTS provider_verification_id;
ALTER TABLE kyc_verifications ALTER COLUMN provider SET DEFAULT 'dojah';
