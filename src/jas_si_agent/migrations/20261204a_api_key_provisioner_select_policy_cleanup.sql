-- Remove the obsolete allow-all SELECT policy for the API-key provisioner.
-- The provisioner only appends API-key rows; it must never enumerate key rows.
-- A missing policy is tolerated; the canonical replay creates the table first.

DROP POLICY IF EXISTS jas_si_provisioner_api_key_select
    ON public.jas_si_api_keys;

DO $$
DECLARE
    v_rls_enabled boolean;
    v_role_inherit boolean;
    v_role_bypass_rls boolean;
BEGIN
    SELECT c.relrowsecurity
      INTO v_rls_enabled
      FROM pg_catalog.pg_class AS c
     WHERE c.oid = 'public.jas_si_api_keys'::regclass;

    IF v_rls_enabled IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION
            'jas_si_api_keys must have row-level security enabled';
    END IF;

    SELECT r.rolinherit, r.rolbypassrls
      INTO v_role_inherit, v_role_bypass_rls
      FROM pg_catalog.pg_roles AS r
     WHERE r.rolname = 'jas_si_provisioner';

    IF v_role_inherit IS DISTINCT FROM FALSE
       OR v_role_bypass_rls IS DISTINCT FROM FALSE THEN
        RAISE EXCEPTION
            'jas_si_provisioner must be NOINHERIT and NOBYPASSRLS';
    END IF;

    -- These privilege checks include effective privileges inherited through
    -- role memberships, table grants, column grants, and PUBLIC grants.
    IF pg_catalog.has_table_privilege(
           'jas_si_provisioner', 'public.jas_si_api_keys', 'SELECT'
       )
       OR pg_catalog.has_any_column_privilege(
           'jas_si_provisioner', 'public.jas_si_api_keys', 'SELECT'
       ) THEN
        RAISE EXCEPTION
            'jas_si_provisioner retains API-key SELECT privilege';
    END IF;

    -- NOINHERIT blocks automatic inheritance; also reject memberships that
    -- could permit SET ROLE into another principal with API-key read access.
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_roles AS member_role
         WHERE member_role.oid <> (
                   SELECT oid FROM pg_catalog.pg_roles
                    WHERE rolname = 'jas_si_provisioner'
               )
           AND pg_catalog.pg_has_role(
                   'jas_si_provisioner', member_role.oid, 'MEMBER'
               )
           AND (
               pg_catalog.has_table_privilege(
                   member_role.rolname, 'public.jas_si_api_keys', 'SELECT'
               )
               OR pg_catalog.has_any_column_privilege(
                   member_role.rolname, 'public.jas_si_api_keys', 'SELECT'
               )
           )
    ) THEN
        RAISE EXCEPTION
            'jas_si_provisioner can assume a role with API-key SELECT privilege';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_policies
         WHERE schemaname = 'public'
           AND tablename = 'jas_si_api_keys'
           AND (
               'jas_si_provisioner' = ANY(roles)
               OR 'public' = ANY(roles)
           )
           AND cmd IN ('SELECT', 'ALL')
    ) THEN
        RAISE EXCEPTION
            'jas_si_provisioner retains an API-key SELECT/ALL RLS policy';
    END IF;
END
$$;
