-- +goose Up
-- Security 2.0 Phase 14 acceptance: suspension generation counter.
-- Every suspension-state change increments generation, so a resume
-- approval binds to the exact suspension epoch it was approved against;
-- an older approval can never override a newer emergency suspension.

ALTER TABLE system_controls
    ADD COLUMN generation bigint NOT NULL DEFAULT 0;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION bump_suspension_generation() RETURNS trigger
    LANGUAGE plpgsql SET search_path = public AS $$
BEGIN
    IF NEW.key = 'auto_distribution_suspended'
       AND (NEW.suspended IS DISTINCT FROM OLD.suspended) THEN
        NEW.generation := COALESCE(OLD.generation, 0) + 1;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER system_controls_suspension_generation
    BEFORE UPDATE ON system_controls
    FOR EACH ROW EXECUTE FUNCTION bump_suspension_generation();

-- +goose Down
DROP TRIGGER IF EXISTS system_controls_suspension_generation ON system_controls;
DROP FUNCTION IF EXISTS bump_suspension_generation();
ALTER TABLE system_controls DROP COLUMN IF EXISTS generation;
