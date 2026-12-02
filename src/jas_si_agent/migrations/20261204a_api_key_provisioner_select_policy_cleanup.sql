-- Remove the obsolete allow-all SELECT policy for the API-key provisioner.
-- The provisioner only appends API-key rows; it must never enumerate key rows.
-- A missing policy is tolerated; the canonical replay creates the table first.

DROP POLICY IF EXISTS jas_si_provisioner_api_key_select
    ON public.jas_si_api_keys;

DO $$
BEGIN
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
