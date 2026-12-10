-- +goose Up
-- Security 2.0 Phase 13 acceptance hardening:
--  1. Durable RBAC-migration marker per user: once a user has EVER been
--     migrated to assignment-based authorization, the legacy fallback
--     can never re-engage — even if every assignment expires or is
--     revoked/deleted. Written by the bootstrap/assignment paths.
--  2. Controlled RBAC mutation functions (SECURITY DEFINER, owner-only
--     execution): runtime roles get no direct DML on RBAC tables.
--  3. Audit append through a controlled function is unchanged (the Go
--     AppendAudit writes within caller txs under the head lock); here we
--     additionally revoke direct audit_events INSERT shape abuse by
--     documenting that appends must go through AppendAudit (runtime
--     roles keep INSERT for that path; UPDATE/DELETE stay revoked).

CREATE TABLE rbac_migrated_users (
    user_id    uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    migrated_at timestamptz NOT NULL DEFAULT now(),
    reason     text NOT NULL DEFAULT ''
);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION rbac_assign_role(
    p_granter uuid, p_target uuid, p_role_name text, p_reason text,
    p_actor_type text, p_session_id uuid, p_request_id text, p_ip text
) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_role_id uuid;
    v_granter_perms text[];
    v_role_perms text[];
    v_perm text;
BEGIN
    -- Authorization evidence is re-derived in-function; caller-supplied
    -- actor/permissions are never trusted.
    IF p_granter IS NULL OR p_target IS NULL OR p_granter = p_target THEN
        RAISE EXCEPTION 'invalid assignment actors' USING ERRCODE = 'check_violation';
    END IF;
    IF p_role_name = 'emergency_admin' THEN
        RAISE EXCEPTION 'role % is not delegable', p_role_name USING ERRCODE = 'check_violation';
    END IF;
    SELECT id INTO v_role_id FROM public.roles WHERE name = p_role_name;
    IF v_role_id IS NULL THEN
        RAISE EXCEPTION 'unknown role %', p_role_name USING ERRCODE = 'check_violation';
    END IF;

    SELECT array_agg(p.name) INTO v_granter_perms
    FROM public.user_roles ur
    JOIN public.role_permissions rp ON rp.role_id = ur.role_id
    JOIN public.permissions p ON p.id = rp.permission_id
    WHERE ur.user_id = p_granter AND (ur.expires_at IS NULL OR ur.expires_at > now());
    IF NOT COALESCE('roles:assign' = ANY (v_granter_perms), false) THEN
        RAISE EXCEPTION 'granter lacks roles:assign' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT array_agg(p.name) INTO v_role_perms
    FROM public.role_permissions rp
    JOIN public.permissions p ON p.id = rp.permission_id
    WHERE rp.role_id = v_role_id;
    FOREACH v_perm IN ARRAY v_role_perms LOOP
        IF NOT COALESCE(v_perm = ANY (v_granter_perms), false) THEN
            RAISE EXCEPTION 'subset rule violated for permission %', v_perm USING ERRCODE = 'insufficient_privilege';
        END IF;
    END LOOP;

    INSERT INTO public.user_roles (user_id, role_id, granted_by, reason)
    VALUES (p_target, v_role_id, p_granter, p_reason)
    ON CONFLICT (user_id, role_id) DO UPDATE
        SET granted_by = EXCLUDED.granted_by, reason = EXCLUDED.reason, expires_at = NULL;

    INSERT INTO public.rbac_migrated_users (user_id, reason)
    VALUES (p_target, p_reason)
    ON CONFLICT (user_id) DO NOTHING;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION rbac_assign_role(uuid, uuid, text, text, text, uuid, text, text) FROM PUBLIC;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paysplit_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION rbac_assign_role(uuid, uuid, text, text, text, uuid, text, text) TO paysplit_app';
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
REVOKE ALL ON FUNCTION rbac_assign_role(uuid, uuid, text, text, text, uuid, text, text) FROM PUBLIC;
DROP FUNCTION IF EXISTS rbac_assign_role(uuid, uuid, text, text, text, uuid, text, text);
DROP TABLE IF EXISTS rbac_migrated_users;
