-- +goose Up
-- Security 2.0 Phase 16 hardening (final acceptance): payout
-- destination snapshot for submission-time revalidation, definer-only
-- risk review recording and policy activation (runtime roles lose
-- direct INSERT on risk_reviews and direct UPDATE of policy
-- activation columns). Additive; no previously committed migration
-- is modified.

ALTER TABLE payouts
    ADD COLUMN beneficiary_version integer NOT NULL DEFAULT 0,
    ADD COLUMN destination_digest text NOT NULL DEFAULT '';
UPDATE payouts p SET beneficiary_version = b.destination_version,
       destination_digest = b.destination_digest
FROM beneficiaries b WHERE b.id = p.beneficiary_id;

-- Definer review recording: validates assessment existence/expiry,
-- hard-prohibition bar, self-review, reviewer permission (assigned
-- roles path), and fresh privileged assurance inside the database,
-- then appends the review + status + event atomically. The API role
-- keeps NO direct INSERT on risk_reviews.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION record_risk_review(p_assessment uuid, p_reviewer uuid, p_session uuid, p_decision text, p_reason text)
    RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    a_actor uuid; a_user uuid; a_dec text; a_exp timestamptz; a_op text; a_opid text;
    v_priv boolean; v_aal integer; v_strong timestamptz; v_id uuid;
BEGIN
    IF p_decision NOT IN ('approved','rejected') THEN
        RAISE EXCEPTION 'invalid review decision' USING ERRCODE = 'check_violation';
    END IF;
    SELECT actor_id, user_id, decision, expires_at, operation_type, operation_id
      INTO a_actor, a_user, a_dec, a_exp, a_op, a_opid
      FROM public.risk_assessments WHERE id = p_assessment FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'assessment not found' USING ERRCODE = 'no_data_found'; END IF;
    IF a_exp <= now() THEN RAISE EXCEPTION 'assessment expired' USING ERRCODE = 'check_violation'; END IF;
    IF p_decision = 'approved' AND a_dec = 'BLOCK' THEN
        RAISE EXCEPTION 'hard prohibition cannot be cleared by review' USING ERRCODE = 'check_violation';
    END IF;
    IF p_reviewer = a_actor OR p_reviewer = a_user THEN
        RAISE EXCEPTION 'self review is not permitted' USING ERRCODE = 'check_violation';
    END IF;
    -- Permission (assigned-roles path; legacy fallback never carried
    -- risk:review by design).
    IF NOT EXISTS (
        SELECT 1 FROM public.user_roles ur
        JOIN public.roles ro ON ro.id = ur.role_id
        JOIN public.role_permissions rp ON rp.role_id = ro.id
        JOIN public.permissions pe ON pe.id = rp.permission_id
        WHERE ur.user_id = p_reviewer AND pe.name = 'risk:review'
          AND (ur.expires_at IS NULL OR ur.expires_at > now())) THEN
        RAISE EXCEPTION 'reviewer lacks risk:review permission' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- Fresh strong assurance for privileged reviewers.
    v_priv := EXISTS (
        SELECT 1 FROM public.user_roles ur JOIN public.roles ro ON ro.id = ur.role_id
        WHERE ur.user_id = p_reviewer AND ro.name IN ('security_admin','finance_ops')
          AND (ur.expires_at IS NULL OR ur.expires_at > now()))
        OR EXISTS (
        SELECT 1 FROM public.users u WHERE u.id = p_reviewer AND u.role = 'admin'
          AND NOT EXISTS (SELECT 1 FROM public.user_roles WHERE user_id = p_reviewer)
          AND NOT EXISTS (SELECT 1 FROM public.rbac_migrated_users WHERE user_id = p_reviewer));
    IF v_priv THEN
        IF p_session IS NULL THEN RAISE EXCEPTION 'fresh authentication required' USING ERRCODE = 'insufficient_privilege'; END IF;
        SELECT aal, strong_auth_time INTO v_aal, v_strong FROM public.auth_sessions
         WHERE id = p_session AND user_id = p_reviewer AND revoked_at IS NULL;
        IF NOT FOUND OR v_aal < 2 OR v_strong IS NULL OR now() - v_strong > interval '15 minutes' THEN
            RAISE EXCEPTION 'fresh authentication required' USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    INSERT INTO public.risk_reviews (assessment_id, reviewer_id, decision, reason)
    VALUES (p_assessment, p_reviewer, p_decision, COALESCE(p_reason,''))
    RETURNING id INTO v_id;
    UPDATE public.risk_assessments SET review_status = p_decision WHERE id = p_assessment;
    INSERT INTO public.risk_assessment_events (assessment_id, event_type, actor_id, reason)
    VALUES (p_assessment, 'reviewed', p_reviewer, p_decision);
    RETURN v_id;
END;
$$;
-- +goose StatementEnd

-- Definer policy activation: only a consumed (EXECUTED) activation
-- intent for this exact policy, made by a distinct maker, freshly
-- consumed, may activate. Deactivation of the prior active policy is
-- in the same function/tx.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION activate_risk_policy(p_policy uuid, p_intent uuid, p_executor uuid)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    v_state text; v_maker uuid; v_target text; v_consumed timestamptz; v_op text;
BEGIN
    SELECT state, maker_id, target_id, consumed_at, operation_type
      INTO v_state, v_maker, v_target, v_consumed, v_op
      FROM public.approval_intents WHERE id = p_intent FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'activation intent not found' USING ERRCODE = 'no_data_found'; END IF;
    IF v_op <> 'risk.policy.activate' OR v_target <> p_policy::text THEN
        RAISE EXCEPTION 'activation intent does not target this policy' USING ERRCODE = 'check_violation';
    END IF;
    IF v_maker = p_executor THEN RAISE EXCEPTION 'maker cannot activate own policy proposal' USING ERRCODE = 'check_violation'; END IF;
    IF v_state <> 'EXECUTED' OR v_consumed IS NULL OR v_consumed < now() - interval '30 minutes' THEN
        RAISE EXCEPTION 'activation intent is not freshly consumed' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.risk_policies WHERE id = p_policy) THEN
        RAISE EXCEPTION 'policy not found' USING ERRCODE = 'no_data_found';
    END IF;
    UPDATE public.risk_policies SET active = false, effective_to = now() WHERE active;
    UPDATE public.risk_policies SET active = true, effective_from = now(), effective_to = NULL,
        approved_by = p_executor, approval_intent_id = p_intent WHERE id = p_policy;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'REVOKE INSERT ON risk_reviews FROM paysplit_app';
        EXECUTE 'REVOKE UPDATE (active, effective_from, effective_to, approved_by, approval_intent_id) ON risk_policies FROM paysplit_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION record_risk_review(uuid, uuid, uuid, text, text), activate_risk_policy(uuid, uuid, uuid) FROM PUBLIC, paysplit_app, paysplit_worker';
        EXECUTE 'GRANT EXECUTE ON FUNCTION record_risk_review(uuid, uuid, uuid, text, text), activate_risk_policy(uuid, uuid, uuid) TO paysplit_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_worker') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION record_risk_review(uuid, uuid, uuid, text, text), activate_risk_policy(uuid, uuid, uuid) FROM paysplit_worker';
        EXECUTE 'REVOKE INSERT ON risk_reviews FROM paysplit_worker';
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Rollback warning: restores direct runtime DML on risk_reviews and
-- policy activation columns (pre-hardening posture) and drops the
-- payout snapshot columns. Never roll back to lower mandatory
-- financial controls in production; use policy mode rollback instead.
DROP FUNCTION IF EXISTS activate_risk_policy(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS record_risk_review(uuid, uuid, uuid, text, text);
ALTER TABLE payouts DROP COLUMN IF EXISTS beneficiary_version;
ALTER TABLE payouts DROP COLUMN IF EXISTS destination_digest;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'GRANT INSERT ON risk_reviews TO paysplit_app';
        EXECUTE 'GRANT UPDATE (active, effective_from, effective_to, approved_by, approval_intent_id) ON risk_policies TO paysplit_app';
    END IF;
END $$;
-- +goose StatementEnd
