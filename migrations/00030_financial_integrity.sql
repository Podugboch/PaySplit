-- +goose Up
-- Security 2.0 Phase 18: financial-integrity hardening.
--
-- 1. Operation-specific posting profiles inside post_ledger_transaction
--    (R-31/R-34/R-43 mitigation): the generic posting boundary now
--    derives authority from durable records. Each permitted kind is
--    bound to its reference pattern, the exact ledger accounts, and
--    the amount of the originating deposit/payout row (or, for
--    `*.reversal`, an exact mirror of the original transaction).
--    A compromised runtime credential can no longer invent a
--    balanced-but-unauthorized posting shape through the function.
--    This proves internal consistency + evidence-row binding; it
--    does NOT prove external provider truth (service-layer provider
--    verification remains authoritative for external facts).
-- 2. Deferred projection invariants: ledger_accounts.balance must
--    equal the signed sum of its entries, and a wallet's
--    available+reserved projection must equal its ledger account
--    balance, both checked at transaction commit. Direct projection
--    edits that desynchronize either side roll back.
-- 3. salary_deposits.source_webhook_event_id: the originating
--    webhook event row, locked FOR UPDATE inside the deposit credit
--    transaction as the conflict-serialization boundary (Phase 17
--    carry-forward).
-- 4. integrity_monitor_runs: durable evidence of continuous
--    invariant-monitor runs.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION post_ledger_transaction(
    p_reference text,
    p_kind text,
    p_description text,
    p_reverses uuid,
    p_account_ids uuid[],
    p_directions text[],
    p_amounts bigint[]
) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    tx_id uuid;
    i int;
    acct record;
    debits bigint := 0;
    credits bigint := 0;
    delta bigint;
    new_bal bigint;
    v_debit_acct uuid;
    v_credit_acct uuid;
    v_debit_code text;
    v_credit_code text;
    v_debit_wallet uuid;
    v_credit_wallet uuid;
    v_ref uuid;
    v_deposit record;
    v_payout record;
    v_collection_acct uuid;
    v_orig_kind text;
BEGIN
    IF p_reference IS NULL OR p_reference = '' OR p_kind IS NULL OR p_kind = '' OR p_description IS NULL OR p_description = '' THEN
        RAISE EXCEPTION 'reference, kind and description are required' USING ERRCODE = 'check_violation';
    END IF;
    IF p_kind NOT IN (
        'deposit', 'allocation', 'payout_reserve', 'payout_settle', 'payout_reversal',
        'deposit_reversal'
    ) AND p_kind NOT LIKE '%.reversal' THEN
        RAISE EXCEPTION 'transaction kind % is not permitted through the posting boundary', p_kind USING ERRCODE = 'check_violation';
    END IF;
    IF p_account_ids IS NULL OR cardinality(p_account_ids) < 2
       OR cardinality(p_account_ids) <> cardinality(p_directions)
       OR cardinality(p_account_ids) <> cardinality(p_amounts) THEN
        RAISE EXCEPTION 'at least two balanced postings are required' USING ERRCODE = 'check_violation';
    END IF;

    FOR i IN 1 .. cardinality(p_account_ids) LOOP
        IF p_amounts[i] <= 0 OR p_directions[i] NOT IN ('debit', 'credit') THEN
            RAISE EXCEPTION 'invalid posting at position %', i USING ERRCODE = 'check_violation';
        END IF;
        IF p_amounts[i] > 900000000000000000 THEN
            RAISE EXCEPTION 'posting amount at position % exceeds safe bound', i USING ERRCODE = 'check_violation';
        END IF;
        IF p_directions[i] = 'debit' THEN
            debits := debits + p_amounts[i];
            v_debit_acct := p_account_ids[i];
        ELSE
            credits := credits + p_amounts[i];
            v_credit_acct := p_account_ids[i];
        END IF;
    END LOOP;
    IF debits <> credits THEN
        RAISE EXCEPTION 'unbalanced posting: debits=% credits=%', debits, credits USING ERRCODE = 'check_violation';
    END IF;
    IF (SELECT COUNT(DISTINCT u) FROM unnest(p_account_ids) AS u) <> cardinality(p_account_ids) THEN
        RAISE EXCEPTION 'duplicate account in posting' USING ERRCODE = 'check_violation';
    END IF;

    -- Phase 18 operation-specific posting profiles. Authority is
    -- derived from durable deposit/payout/original-transaction rows
    -- and well-known system/wallet accounts, never from caller text
    -- alone (reference pattern selects the profile; the row binds
    -- amount, owner and accounts).
    IF p_kind LIKE '%.reversal' THEN
        IF p_reverses IS NULL THEN
            RAISE EXCEPTION 'reversal posting requires the original transaction' USING ERRCODE = 'check_violation';
        END IF;
        SELECT kind INTO v_orig_kind FROM public.ledger_transactions WHERE id = p_reverses;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'reversal target not found' USING ERRCODE = 'check_violation';
        END IF;
        IF p_kind <> v_orig_kind || '.reversal' THEN
            RAISE EXCEPTION 'reversal kind % does not match original kind %', p_kind, v_orig_kind USING ERRCODE = 'check_violation';
        END IF;
        -- Postings must be the exact mirror multiset of the original.
        IF EXISTS (
            (SELECT e.account_id,
                    CASE e.direction WHEN 'debit' THEN 'credit' ELSE 'debit' END AS direction,
                    e.amount_kobo
               FROM public.ledger_entries e WHERE e.transaction_id = p_reverses
             EXCEPT ALL
             SELECT unnest(p_account_ids), unnest(p_directions), unnest(p_amounts))
            UNION ALL
            (SELECT unnest(p_account_ids), unnest(p_directions), unnest(p_amounts)
             EXCEPT ALL
             SELECT e.account_id,
                    CASE e.direction WHEN 'debit' THEN 'credit' ELSE 'debit' END,
                    e.amount_kobo
               FROM public.ledger_entries e WHERE e.transaction_id = p_reverses)
        ) THEN
            RAISE EXCEPTION 'reversal postings do not mirror the original transaction' USING ERRCODE = 'check_violation';
        END IF;
        IF EXISTS (SELECT 1 FROM public.ledger_transactions WHERE reverses_transaction_id = p_reverses) THEN
            RAISE EXCEPTION 'original transaction % already reversed', p_reverses USING ERRCODE = 'check_violation';
        END IF;
    ELSE
        IF p_reverses IS NOT NULL THEN
            RAISE EXCEPTION 'only *.reversal postings may reference an original transaction' USING ERRCODE = 'check_violation';
        END IF;
        IF cardinality(p_account_ids) <> 2 OR p_amounts[1] <> p_amounts[2]
           OR v_debit_acct IS NULL OR v_credit_acct IS NULL THEN
            RAISE EXCEPTION 'posting profile for kind % requires exactly two equal opposite postings', p_kind USING ERRCODE = 'check_violation';
        END IF;
        SELECT code, wallet_id INTO v_debit_code, v_debit_wallet FROM public.ledger_accounts WHERE id = v_debit_acct;
        SELECT code, wallet_id INTO v_credit_code, v_credit_wallet FROM public.ledger_accounts WHERE id = v_credit_acct;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'posting account not found' USING ERRCODE = 'check_violation';
        END IF;

        IF p_kind = 'deposit' THEN
            IF p_reference !~ '^deposit:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
                RAISE EXCEPTION 'deposit posting reference must be deposit:<salary_deposit_id>' USING ERRCODE = 'check_violation';
            END IF;
            v_ref := split_part(p_reference, ':', 2)::uuid;
            SELECT * INTO v_deposit FROM public.salary_deposits WHERE id = v_ref;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'deposit % not found for posting profile', v_ref USING ERRCODE = 'check_violation';
            END IF;
            IF p_amounts[1] <> v_deposit.amount_kobo THEN
                RAISE EXCEPTION 'deposit posting amount does not match deposit row' USING ERRCODE = 'check_violation';
            END IF;
            IF v_deposit.status NOT IN ('received', 'processing') THEN
                RAISE EXCEPTION 'deposit posting is not permitted for a % deposit', v_deposit.status USING ERRCODE = 'check_violation';
            END IF;
            IF v_debit_code <> 'ASSET:PAYSTACK_CLEARING' THEN
                RAISE EXCEPTION 'deposit posting must debit provider clearing' USING ERRCODE = 'check_violation';
            END IF;
            SELECT la.id INTO v_collection_acct FROM public.ledger_accounts la
                JOIN public.wallets w ON w.id = la.wallet_id
                WHERE w.user_id = v_deposit.user_id AND w.type = 'collection';
            IF v_credit_acct <> v_collection_acct THEN
                RAISE EXCEPTION 'deposit posting must credit the depositor collection wallet' USING ERRCODE = 'check_violation';
            END IF;

        ELSIF p_kind = 'allocation' THEN
            IF p_reference !~ ':savings:' THEN
                RAISE EXCEPTION 'allocation posting reference must carry the savings execution identity' USING ERRCODE = 'check_violation';
            END IF;
            IF v_debit_wallet IS NULL OR v_credit_wallet IS NULL OR v_debit_acct = v_credit_acct THEN
                RAISE EXCEPTION 'savings allocation must move between two wallet accounts' USING ERRCODE = 'check_violation';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM public.split_executions e
                WHERE e.reference = split_part(p_reference, ':savings:', 1)) THEN
                RAISE EXCEPTION 'savings allocation does not name a durable split execution' USING ERRCODE = 'check_violation';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM public.wallets wd JOIN public.wallets wc
                    ON wc.user_id = wd.user_id
                WHERE wd.id = v_debit_wallet AND wd.type = 'collection'
                  AND wc.id = v_credit_wallet AND wc.type = 'savings'
            ) THEN
                RAISE EXCEPTION 'savings allocation must debit collection and credit savings of the same user' USING ERRCODE = 'check_violation';
            END IF;

        ELSIF p_kind IN ('payout_reserve', 'payout_settle', 'payout_reversal') THEN
            IF p_kind = 'payout_reserve' THEN
                IF p_reference !~ '^payout_reserve:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(:[0-9]+)?$'
                   AND p_reference !~ '^payout_reserve_retry:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(:[0-9]+)?$' THEN
                    RAISE EXCEPTION 'payout_reserve reference must be payout_reserve:<payout_id> or payout_reserve_retry:<payout_id>:<n>' USING ERRCODE = 'check_violation';
                END IF;
            ELSE
                IF p_reference !~ ('^' || p_kind || ':[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(:[0-9]+)?$') THEN
                    RAISE EXCEPTION '% reference must be %:<payout_id>', p_kind, p_kind USING ERRCODE = 'check_violation';
                END IF;
            END IF;
            v_ref := split_part(p_reference, ':', 2)::uuid;
            SELECT * INTO v_payout FROM public.payouts WHERE id = v_ref;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'payout % not found for posting profile', v_ref USING ERRCODE = 'check_violation';
            END IF;
            IF p_amounts[1] <> v_payout.amount_kobo THEN
                RAISE EXCEPTION '% posting amount does not match payout row', p_kind USING ERRCODE = 'check_violation';
            END IF;
            SELECT la.id INTO v_collection_acct FROM public.ledger_accounts la
                JOIN public.wallets w ON w.id = la.wallet_id
                WHERE w.user_id = v_payout.user_id AND w.type = 'collection';
            IF p_kind = 'payout_reserve' THEN
                IF NOT EXISTS (SELECT 1 FROM public.split_allocations al
                    WHERE al.id = v_payout.allocation_id AND al.execution_id = v_payout.execution_id
                      AND al.amount_kobo = v_payout.amount_kobo) THEN
                    RAISE EXCEPTION 'payout_reserve does not match a durable split allocation' USING ERRCODE = 'check_violation';
                END IF;
                IF v_debit_acct <> v_collection_acct OR v_credit_code <> 'LIABILITY:PAYOUT_PAYABLE' THEN
                    RAISE EXCEPTION 'payout_reserve must debit collection wallet and credit payouts payable' USING ERRCODE = 'check_violation';
                END IF;
            ELSIF p_kind = 'payout_settle' THEN
                IF v_debit_code <> 'LIABILITY:PAYOUT_PAYABLE' OR v_credit_code <> 'ASSET:PAYSTACK_CLEARING' THEN
                    RAISE EXCEPTION 'payout_settle must debit payouts payable and credit provider clearing' USING ERRCODE = 'check_violation';
                END IF;
                IF v_payout.status IN ('success', 'failed', 'reversed') THEN
                    RAISE EXCEPTION 'payout_settle is not permitted for a % payout', v_payout.status USING ERRCODE = 'check_violation';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM public.payment_intents i
                    JOIN public.payment_attempts a ON a.id = i.current_attempt_id
                    WHERE i.payout_id = v_payout.id
                      AND i.state IN ('submitted', 'processing', 'unknown')) THEN
                    RAISE EXCEPTION 'payout_settle requires a submitted payment intent with a current provider attempt' USING ERRCODE = 'check_violation';
                END IF;
            ELSE
                IF v_debit_code <> 'LIABILITY:PAYOUT_PAYABLE' OR v_credit_acct <> v_collection_acct THEN
                    RAISE EXCEPTION 'payout_reversal must debit payouts payable and credit collection wallet' USING ERRCODE = 'check_violation';
                END IF;
                IF v_payout.status IN ('failed', 'reversed') THEN
                    RAISE EXCEPTION 'payout_reversal is not permitted for a % payout', v_payout.status USING ERRCODE = 'check_violation';
                END IF;
            END IF;

        ELSIF p_kind = 'deposit_reversal' THEN
            IF p_reference !~ '^deposit_reversal:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
                RAISE EXCEPTION 'deposit_reversal reference must be deposit_reversal:<salary_deposit_id>' USING ERRCODE = 'check_violation';
            END IF;
            v_ref := split_part(p_reference, ':', 2)::uuid;
            SELECT * INTO v_deposit FROM public.salary_deposits WHERE id = v_ref;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'deposit % not found for posting profile', v_ref USING ERRCODE = 'check_violation';
            END IF;
            IF p_amounts[1] > v_deposit.amount_kobo THEN
                RAISE EXCEPTION 'deposit_reversal amount exceeds deposit row' USING ERRCODE = 'check_violation';
            END IF;
            IF v_deposit.classification_status = 'held_reversed' THEN
                RAISE EXCEPTION 'deposit_reversal is not permitted: deposit already reversed' USING ERRCODE = 'check_violation';
            END IF;
            SELECT la.id INTO v_collection_acct FROM public.ledger_accounts la
                JOIN public.wallets w ON w.id = la.wallet_id
                WHERE w.user_id = v_deposit.user_id AND w.type = 'collection';
            IF v_debit_acct <> v_collection_acct OR v_credit_code <> 'ASSET:PAYSTACK_CLEARING' THEN
                RAISE EXCEPTION 'deposit_reversal must debit collection wallet and credit provider clearing' USING ERRCODE = 'check_violation';
            END IF;
        END IF;
    END IF;

    INSERT INTO public.ledger_transactions (reference, kind, description, reverses_transaction_id)
    VALUES (p_reference, p_kind, p_description, p_reverses)
    RETURNING id INTO tx_id;

    FOR acct IN
        SELECT a.id, a.normal_side, a.balance
        FROM public.ledger_accounts a
        WHERE a.id = ANY (p_account_ids)
        ORDER BY a.id
        FOR UPDATE
    LOOP
        DECLARE
            dir text;
            amt bigint;
        BEGIN
            SELECT p_directions[k], p_amounts[k] INTO dir, amt
            FROM generate_series(1, cardinality(p_account_ids)) AS k
            WHERE p_account_ids[k] = acct.id
            LIMIT 1;
            IF dir IS NULL THEN
                RAISE EXCEPTION 'account % missing from postings', acct.id USING ERRCODE = 'check_violation';
            END IF;
            delta := amt;
            IF dir <> acct.normal_side THEN
                delta := -amt;
            END IF;
            new_bal := acct.balance + delta;
            IF new_bal < 0 THEN
                RAISE EXCEPTION 'account % would go negative', acct.id USING ERRCODE = 'check_violation';
            END IF;
            INSERT INTO public.ledger_entries (transaction_id, account_id, direction, amount_kobo, balance_before, balance_after)
            VALUES (tx_id, acct.id, dir, amt, acct.balance, new_bal);
            UPDATE public.ledger_accounts SET balance = new_bal WHERE id = acct.id;
        END;
    END LOOP;

    RETURN tx_id;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION post_ledger_transaction(text, text, text, uuid, uuid[], text[], bigint[]) FROM PUBLIC;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION post_ledger_transaction(text, text, text, uuid, uuid[], text[], bigint[]) TO paysplit_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_worker') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION post_ledger_transaction(text, text, text, uuid, uuid[], text[], bigint[]) TO paysplit_worker';
    END IF;
END $$;
-- +goose StatementEnd

-- Deferred projection invariants (commit-time; legitimate
-- multi-statement transactions are judged on committed state only).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION check_ledger_account_projection() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    v_sum bigint;
    v_side text;
    v_bal bigint;
BEGIN
    -- Re-read the current row: deferred row triggers fire once per
    -- UPDATE version, and a multi-posting transaction may update
    -- the same account several times; only the final committed
    -- state is judged.
    SELECT normal_side, balance INTO v_side, v_bal FROM public.ledger_accounts WHERE id = NEW.id;
    SELECT COALESCE(SUM(CASE WHEN e.direction = v_side THEN e.amount_kobo ELSE -e.amount_kobo END), 0)
      INTO v_sum FROM public.ledger_entries e WHERE e.account_id = NEW.id;
    IF v_sum <> v_bal THEN
        RAISE EXCEPTION 'ledger account % projection balance % does not equal signed entry sum %',
            NEW.id, v_bal, v_sum USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER ledger_accounts_projection_consistent
    AFTER UPDATE OF balance ON ledger_accounts
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_ledger_account_projection();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION check_wallet_projection() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    v_bal bigint;
    v_proj bigint;
BEGIN
    SELECT balance INTO v_bal FROM public.ledger_accounts WHERE wallet_id = NEW.id;
    SELECT available_balance + reserved_balance INTO v_proj FROM public.wallets WHERE id = NEW.id;
    IF FOUND AND v_proj <> v_bal THEN
        RAISE EXCEPTION 'wallet % projection % does not equal ledger wallet balance %',
            NEW.id, v_proj, v_bal USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER wallets_projection_consistent
    AFTER UPDATE OF available_balance, reserved_balance ON wallets
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_wallet_projection();

ALTER TABLE salary_deposits
    ADD COLUMN IF NOT EXISTS source_webhook_event_id uuid REFERENCES webhook_events (id) ON DELETE SET NULL;

CREATE TABLE integrity_monitor_runs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    mode           text NOT NULL DEFAULT 'observe' CHECK (mode IN ('observe', 'enforce')),
    started_at     timestamptz NOT NULL DEFAULT now(),
    finished_at    timestamptz,
    drift_count    integer NOT NULL DEFAULT 0,
    critical_count integer NOT NULL DEFAULT 0,
    details        jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX integrity_monitor_runs_created_idx ON integrity_monitor_runs (created_at DESC);

-- Fencing generation monotonicity: runtime roles hold UPDATE on
-- jobs (claim/heartbeat/complete), so a direct-SQL token regression
-- is blocked at the database regardless of caller.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION check_job_fencing_monotonic() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.fencing_token < OLD.fencing_token THEN
        RAISE EXCEPTION 'job fencing_token cannot regress (% -> %)', OLD.fencing_token, NEW.fencing_token
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS jobs_fencing_monotonic ON jobs;
CREATE TRIGGER jobs_fencing_monotonic
    BEFORE UPDATE OF fencing_token ON jobs
    FOR EACH ROW EXECUTE FUNCTION check_job_fencing_monotonic();

-- Phase 18 checkpoint A: policy activation serializes against
-- in-flight assessments. Risk assessment reads the active policy
-- under pg_advisory_xact_lock_shared('risk_policy:active') (runtime
-- roles lack UPDATE on risk_policies, so row locks are unavailable);
-- activation takes the exclusive advisory lock first, so a risky
-- activation committed before an assessment's read is observed, and
-- an in-flight assessment finishes under the policy it read. The
-- function body is otherwise identical to 00027.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION activate_risk_policy(p_policy uuid, p_intent uuid, p_executor uuid)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    v_state text; v_maker uuid; v_target text; v_consumed timestamptz; v_op text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('risk_policy:active', 0));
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

-- +goose Down
DROP TRIGGER IF EXISTS jobs_fencing_monotonic ON jobs;
DROP FUNCTION IF EXISTS check_job_fencing_monotonic();
DROP TABLE IF EXISTS integrity_monitor_runs;
ALTER TABLE salary_deposits DROP COLUMN IF EXISTS source_webhook_event_id;
DROP TRIGGER IF EXISTS wallets_projection_consistent ON wallets;
DROP TRIGGER IF EXISTS ledger_accounts_projection_consistent ON ledger_accounts;
DROP FUNCTION IF EXISTS check_wallet_projection();
DROP FUNCTION IF EXISTS check_ledger_account_projection();
-- Down intentionally does NOT restore the pre-Phase-18 generic
-- posting function body: roll back operationally (monitor observe /
-- protective suspension) rather than resurrecting unauthenticated
-- posting shapes. The original function remains profile-enforcing.
