-- +goose Up
-- Security 2.0 Phase 16 complete acceptance (H-W):
--  * assessment expiry becomes immutable evidence (no expiry extension)
--  * velocity reservation lifecycle transitions are one-way
--    (reserved -> consumed/released/expired only; no resurrection)
--  * server-enforced uniqueness of an executed operation instance
--    (creation/retry assessments linked to a payout), preventing
--    client-instance replay from creating a second financial effect.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION risk_assessment_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'risk_assessments is append-only: DELETE not permitted' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.operation_type IS DISTINCT FROM OLD.operation_type
       OR NEW.operation_instance IS DISTINCT FROM OLD.operation_instance
       OR NEW.actor_id IS DISTINCT FROM OLD.actor_id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.beneficiary_id IS DISTINCT FROM OLD.beneficiary_id
       OR NEW.beneficiary_version IS DISTINCT FROM OLD.beneficiary_version
       OR NEW.destination_digest IS DISTINCT FROM OLD.destination_digest
       OR NEW.canonical_digest IS DISTINCT FROM OLD.canonical_digest
       OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
       OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
       OR NEW.signal_snapshot IS DISTINCT FROM OLD.signal_snapshot
       OR NEW.rule_outcomes IS DISTINCT FROM OLD.rule_outcomes
       OR NEW.decision IS DISTINCT FROM OLD.decision
       OR NEW.effective_decision IS DISTINCT FROM OLD.effective_decision
       OR NEW.reason_codes IS DISTINCT FROM OLD.reason_codes
       OR NEW.required_controls IS DISTINCT FROM OLD.required_controls
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'risk_assessments decision evidence is immutable' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION risk_reservation_immutable() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'velocity_reservations: DELETE not permitted (release is a state transition)' USING ERRCODE = 'restrict_violation';
    END IF;
    -- Scope key may change ONLY as part of a digest rebind, where the
    -- new scope must be exactly 'destination:'||new destination_digest
    -- and the old scope was exactly 'destination:'||old digest.
    IF NEW.scope_key IS DISTINCT FROM OLD.scope_key
       AND NOT (NEW.scope_key = 'destination:' || NEW.destination_digest
                AND OLD.scope_key = 'destination:' || OLD.destination_digest) THEN
        RAISE EXCEPTION 'velocity_reservations core fields are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.operation_instance IS DISTINCT FROM OLD.operation_instance
       OR NEW.amount_kobo IS DISTINCT FROM OLD.amount_kobo
       OR NEW.item_count IS DISTINCT FROM OLD.item_count THEN
        RAISE EXCEPTION 'velocity_reservations core fields are immutable' USING ERRCODE = 'check_violation';
    END IF;
    -- One-way lifecycle: reserved -> consumed|released|expired.
    -- Consumed/released/expired are terminal for velocity purposes;
    -- no resurrection of consumed budgets.
    IF OLD.state <> 'reserved' AND NEW.state IS DISTINCT FROM OLD.state THEN
        RAISE EXCEPTION 'velocity_reservations: % is terminal, cannot transition to %', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE UNIQUE INDEX risk_assessments_executed_instance_uidx
    ON risk_assessments (operation_instance)
    WHERE execution_link <> '' AND operation_type IN ('payout_create', 'payout_retry');

-- +goose Down
DROP INDEX IF EXISTS risk_assessments_executed_instance_uidx;
-- Restoring the previous trigger bodies is intentionally not done:
-- the hardened triggers only narrow permissible transitions.
