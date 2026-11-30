-- Reassert the API-key provisioner role and table ACL boundary.
-- LOGIN is deliberately preserved: the application connects as this role.
-- NOINHERIT prevents future membership grants from silently widening authority.

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'jas_si_provisioner'
    ) THEN
        ALTER ROLE jas_si_provisioner NOINHERIT;
    END IF;
END
$$;

REVOKE SELECT, UPDATE
    ON TABLE public.jas_si_api_keys
    FROM jas_si_provisioner;
REVOKE SELECT
    ON TABLE public.jas_si_api_key_provisioning_runs
    FROM jas_si_provisioner;

-- Table-level REVOKE does not remove independent column-level ACL entries.
DO $$
DECLARE
    target_table regclass;
    column_list text;
BEGIN
    target_table := 'public.jas_si_api_keys'::regclass;
    SELECT string_agg(format('%I', attname), ', ' ORDER BY attnum)
      INTO column_list
      FROM pg_catalog.pg_attribute
     WHERE attrelid = target_table
       AND attnum > 0
       AND NOT attisdropped;
    IF column_list IS NOT NULL THEN
        EXECUTE format(
            'REVOKE SELECT (%1$s), UPDATE (%1$s) ON TABLE %2$s FROM jas_si_provisioner',
            column_list,
            target_table
        );
    END IF;

    target_table := 'public.jas_si_api_key_provisioning_runs'::regclass;
    SELECT string_agg(format('%I', attname), ', ' ORDER BY attnum)
      INTO column_list
      FROM pg_catalog.pg_attribute
     WHERE attrelid = target_table
       AND attnum > 0
       AND NOT attisdropped;
    IF column_list IS NOT NULL THEN
        EXECUTE format(
            'REVOKE SELECT (%1$s) ON TABLE %2$s FROM jas_si_provisioner',
            column_list,
            target_table
        );
    END IF;
END
$$;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'jas_si_provisioner'
          AND rolinherit
    ) THEN
        RAISE EXCEPTION 'jas_si_provisioner must be NOINHERIT';
    END IF;

    IF pg_catalog.has_table_privilege(
        'jas_si_provisioner', 'public.jas_si_api_keys', 'SELECT'
    ) OR pg_catalog.has_any_column_privilege(
        'jas_si_provisioner', 'public.jas_si_api_keys', 'SELECT'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_provisioner', 'public.jas_si_api_keys', 'UPDATE'
    ) OR pg_catalog.has_any_column_privilege(
        'jas_si_provisioner', 'public.jas_si_api_keys', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'jas_si_provisioner retains API-key read/update privileges';
    END IF;

    IF pg_catalog.has_table_privilege(
        'jas_si_provisioner', 'public.jas_si_api_key_provisioning_runs', 'SELECT'
    ) OR pg_catalog.has_any_column_privilege(
        'jas_si_provisioner', 'public.jas_si_api_key_provisioning_runs', 'SELECT'
    ) THEN
        RAISE EXCEPTION 'jas_si_provisioner retains provisioning-run SELECT';
    END IF;
END
$$;
