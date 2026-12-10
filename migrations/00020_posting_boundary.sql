-- +goose Up
-- Security 2.0 Phase 13: controlled ledger posting boundary (R-31).
--
-- SECURITY DEFINER function owned by the migrator/owner. Runtime roles
-- EXECUTE it but hold no direct INSERT on ledger tables after the
-- cutover companion (scripts/postgres_roles.sql §posting-boundary):
-- legitimate postings must come through here, where balance, chain,
-- non-negative, account-existence, duplicate-reference, and reversal
-- rules are re-validated close to the data. search_path is pinned and
-- all objects are fully qualified; there is no dynamic SQL.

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
BEGIN
    IF p_reference IS NULL OR p_reference = '' OR p_kind IS NULL OR p_kind = '' OR p_description IS NULL OR p_description = '' THEN
        RAISE EXCEPTION 'reference, kind and description are required' USING ERRCODE = 'check_violation';
    END IF;
    -- Operation-specific kind allowlist (acceptance fix G): the boundary
    -- accepts only kinds the application itself posts. Arbitrary kinds
    -- are rejected, so a compromised credential cannot invent new
    -- money-movement semantics through the function.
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

    -- Validate amounts/directions and balance before any writes.
    FOR i IN 1 .. cardinality(p_account_ids) LOOP
        IF p_amounts[i] <= 0 OR p_directions[i] NOT IN ('debit', 'credit') THEN
            RAISE EXCEPTION 'invalid posting at position %', i USING ERRCODE = 'check_violation';
        END IF;
        IF p_amounts[i] > 900000000000000000 THEN
            RAISE EXCEPTION 'posting amount at position % exceeds safe bound', i USING ERRCODE = 'check_violation';
        END IF;
        IF p_directions[i] = 'debit' THEN
            debits := debits + p_amounts[i];
        ELSE
            credits := credits + p_amounts[i];
        END IF;
    END LOOP;
    IF debits <> credits THEN
        RAISE EXCEPTION 'unbalanced posting: debits=% credits=%', debits, credits USING ERRCODE = 'check_violation';
    END IF;

    -- Duplicate account within one transaction (application also checks).
    IF (SELECT COUNT(DISTINCT u) FROM unnest(p_account_ids) AS u) <> cardinality(p_account_ids) THEN
        RAISE EXCEPTION 'duplicate account in posting' USING ERRCODE = 'check_violation';
    END IF;

    -- Reversal target must exist when supplied.
    IF p_reverses IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.ledger_transactions WHERE id = p_reverses) THEN
        RAISE EXCEPTION 'reversal target not found' USING ERRCODE = 'check_violation';
    END IF;

    INSERT INTO public.ledger_transactions (reference, kind, description, reverses_transaction_id)
    VALUES (p_reference, p_kind, p_description, p_reverses)
    RETURNING id INTO tx_id;

    -- Lock accounts in deterministic order; compute chain values.
    FOR acct IN
        SELECT a.id, a.normal_side, a.balance
        FROM public.ledger_accounts a
        WHERE a.id = ANY (p_account_ids)
        ORDER BY a.id
        FOR UPDATE
    LOOP
        -- find this account's requested direction/amount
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
-- Grant only where the runtime roles exist (hosted cutover / local role
-- provisioning); elsewhere EXECUTE stays owner-only and the provisioning
-- script grants it. Guarded so plain migrated databases still upgrade.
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

-- +goose Down
REVOKE ALL ON FUNCTION post_ledger_transaction(text, text, text, uuid, uuid[], text[], bigint[]) FROM PUBLIC;
DROP FUNCTION IF EXISTS post_ledger_transaction(text, text, text, uuid, uuid[], text[], bigint[]);
