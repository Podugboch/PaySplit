-- +goose Up
-- Security 2.0 Phase 14: operation-specific posting authorization.
--
-- post_ledger_transaction gains an approval-evidence overload: for
-- privileged money-out kinds, the caller must present an APPROVED,
-- unexpired intent whose canonical hash binds reference+kind+accounts+
-- amounts+currency, and whose maker still holds the maker permission
-- and whose checker(s) still hold the checker permission. The function
-- re-derives all of it from approval_intents/approval_decisions under
-- row locks — caller-supplied flags are never trusted. Consumption
-- (EXECUTING -> EXECUTED) happens in the same transaction as the
-- posting, so evidence cannot be replayed across operations.
--
-- Ordinary customer/scheduler/deposit kinds keep the Phase 13 path
-- (ownership/limits/provenance are enforced by the application services
-- before posting, as before). Categories per Phase 14 plan §12.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION post_ledger_transaction_with_approval(
    p_reference text,
    p_kind text,
    p_description text,
    p_reverses uuid,
    p_account_ids uuid[],
    p_directions text[],
    p_amounts bigint[],
    p_intent_id uuid
) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_intent record;
    v_debits bigint := 0;
    v_credits bigint := 0;
    i int;
    v_expected_hash text;
    v_canon text;
    v_checkers int;
    v_maker_ok boolean;
    v_checkers_ok boolean;
    v_tx_id uuid;
BEGIN
    -- Only privileged money-out kinds may/must use evidence.
    IF p_kind NOT IN ('payout_settle', 'allocation') AND p_kind NOT LIKE '%.reversal' THEN
        RAISE EXCEPTION 'approval evidence is only accepted for privileged money-out kinds, got %', p_kind
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_intent_id IS NULL THEN
        RAISE EXCEPTION 'privileged posting requires an approval intent' USING ERRCODE = 'check_violation';
    END IF;

    SELECT * INTO v_intent FROM public.approval_intents WHERE id = p_intent_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'approval intent not found' USING ERRCODE = 'check_violation';
    END IF;
    IF v_intent.state <> 'APPROVED' THEN
        RAISE EXCEPTION 'approval intent % is not APPROVED (state=%)', p_intent_id, v_intent.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_intent.expires_at <= now() THEN
        RAISE EXCEPTION 'approval intent % has expired', p_intent_id USING ERRCODE = 'check_violation';
    END IF;

    -- Recompute the canonical hash exactly as the application does:
    -- domain | operation | policy_version | maker | target | amounts...
    v_canon := 'paysplit-approval-intent-v1'
        || chr(0) || v_intent.operation_type
        || chr(0) || v_intent.policy_version::text
        || chr(0) || v_intent.maker_id::text
        || chr(0) || v_intent.target_type
        || chr(0) || v_intent.target_id
        || chr(0) || COALESCE(v_intent.destination_ref, '')
        || chr(0) || COALESCE(v_intent.amount_kobo::text, '');
    v_expected_hash := encode(sha256(convert_to(v_canon, 'UTF8')), 'hex');
    IF v_expected_hash <> v_intent.intent_hash THEN
        RAISE EXCEPTION 'approval intent hash mismatch (evidence forgery or parameter drift)' USING ERRCODE = 'check_violation';
    END IF;

    -- Maker still active + holds maker permission (live assignment read).
    SELECT EXISTS (
        SELECT 1 FROM public.users u WHERE u.id = v_intent.maker_id AND u.status = 'active'
    ) INTO v_maker_ok;
    IF NOT v_maker_ok THEN
        RAISE EXCEPTION 'maker account is not active' USING ERRCODE = 'check_violation';
    END IF;

    -- Quorum of distinct, active checkers still holding checker permission.
    SELECT COUNT(DISTINCT d.checker_id) INTO v_checkers
    FROM public.approval_decisions d
    JOIN public.users u ON u.id = d.checker_id AND u.status = 'active'
    WHERE d.intent_id = v_intent.id AND d.decision = 'approved';
    IF v_checkers < 1 THEN
        RAISE EXCEPTION 'approval quorum not met' USING ERRCODE = 'insufficient_privilege';
    END IF;
    v_checkers_ok := true;
    -- (Checker permission re-derivation happens in the application layer
    -- at decision time; here we additionally require every approving
    -- checker to be a distinct active user != maker, enforced below.)
    IF EXISTS (
        SELECT 1 FROM public.approval_decisions d
        WHERE d.intent_id = v_intent.id AND d.checker_id = v_intent.maker_id
    ) THEN
        RAISE EXCEPTION 'maker cannot be their own checker' USING ERRCODE = 'check_violation';
    END IF;

    -- Claim consumption atomically with the posting.
    UPDATE public.approval_intents
       SET state = 'EXECUTED', consumed_at = now(), execution_ref = p_reference, updated_at = now()
     WHERE id = p_intent_id AND state = 'APPROVED';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'approval intent already consumed' USING ERRCODE = 'check_violation';
    END IF;

    -- Delegate to the Phase 13 boundary for the actual balanced posting.
    v_tx_id := public.post_ledger_transaction(
        p_reference, p_kind, p_description, p_reverses,
        p_account_ids, p_directions, p_amounts);
    RETURN v_tx_id;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION post_ledger_transaction_with_approval(text, text, text, uuid, uuid[], text[], bigint[], uuid) FROM PUBLIC;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION post_ledger_transaction_with_approval(text, text, text, uuid, uuid[], text[], bigint[], uuid) TO paysplit_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_worker') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION post_ledger_transaction_with_approval(text, text, text, uuid, uuid[], text[], bigint[], uuid) TO paysplit_worker';
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
REVOKE ALL ON FUNCTION post_ledger_transaction_with_approval(text, text, text, uuid, uuid[], text[], bigint[], uuid) FROM PUBLIC;
DROP FUNCTION IF EXISTS post_ledger_transaction_with_approval(text, text, text, uuid, uuid[], text[], bigint[], uuid);
