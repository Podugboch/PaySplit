-- +goose Up
-- Security 2.0 Phase 17: webhook evidence hardening metadata.
-- signature_kid records the matched Paystack signing-key identifier
-- (new header scheme only; NULL for legacy/Monnify/Bytid/historical
-- rows — historical events are never retroactively claimed verified
-- under a newer protocol). conflict_detected_at marks event IDs that
-- were redelivered with a different payload (original row evidence is
-- preserved; the conflicting payload is recorded as a discrepancy).

ALTER TABLE webhook_events
    ADD COLUMN signature_kid text NOT NULL DEFAULT '',
    ADD COLUMN conflict_detected_at timestamptz;

-- Evidence immutability: provider identity, event identity, type,
-- payload digest/payloads and matched key id are immutable after
-- insert. Processing columns (status, job, attempts, conflict stamp)
-- remain mutable for the lifecycle. DELETE is not permitted (retention
-- purge UPDATEs payload columns to NULL — expressly allowed below).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION webhook_evidence_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'webhook_events evidence rows cannot be deleted' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.provider IS DISTINCT FROM OLD.provider
       OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.event_type IS DISTINCT FROM OLD.event_type
       OR NEW.payload_sha256 IS DISTINCT FROM OLD.payload_sha256
       OR NEW.payload IS DISTINCT FROM OLD.payload
       OR NEW.signature_kid IS DISTINCT FROM OLD.signature_kid THEN
        RAISE EXCEPTION 'webhook evidence columns are immutable' USING ERRCODE = 'check_violation';
    END IF;
    -- Encrypted payload may only transition to NULL (retention purge).
    IF NEW.payload_encrypted IS DISTINCT FROM OLD.payload_encrypted
       AND NEW.payload_encrypted IS NOT NULL THEN
        RAISE EXCEPTION 'webhook encrypted payload may only be purged to NULL' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER webhook_events_evidence_immutable
    BEFORE UPDATE OR DELETE ON webhook_events
    FOR EACH ROW EXECUTE FUNCTION webhook_evidence_immutable();

-- +goose Down
DROP TRIGGER IF EXISTS webhook_events_evidence_immutable ON webhook_events;
DROP FUNCTION IF EXISTS webhook_evidence_immutable();
ALTER TABLE webhook_events DROP COLUMN IF EXISTS signature_kid;
ALTER TABLE webhook_events DROP COLUMN IF EXISTS conflict_detected_at;
