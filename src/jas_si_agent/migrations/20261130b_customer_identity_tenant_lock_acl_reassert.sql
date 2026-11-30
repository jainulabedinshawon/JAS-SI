-- Reassert the dedicated customer identity owner's least-privilege tenant row-lock boundary.
-- This repairs catalog drift without replaying the older identity-routine migration,
-- which would also replace routines that have since received security fixes.

DO $migration$
DECLARE
    v_rls_enabled boolean;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'jas_si_customer_identity_owner'
    ) THEN
        RAISE EXCEPTION 'Customer identity owner role is missing';
    END IF;

    IF pg_catalog.to_regclass('public.jas_si_tenants') IS NULL THEN
        RAISE EXCEPTION 'Tenant table is missing';
    END IF;

    SELECT c.relrowsecurity
      INTO v_rls_enabled
      FROM pg_catalog.pg_class c
     WHERE c.oid = 'public.jas_si_tenants'::regclass;

    IF NOT COALESCE(v_rls_enabled, false) THEN
        RAISE EXCEPTION 'Tenant row-level security must remain enabled';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_attribute a
         WHERE a.attrelid = 'public.jas_si_tenants'::regclass
           AND a.attname = 'provisioning_lock_version'
           AND a.attnum > 0
           AND NOT a.attisdropped
    ) THEN
        RAISE EXCEPTION 'Tenant provisioning lock column is missing';
    END IF;
END
$migration$;

-- Column-scoped grants are sufficient for row-locking and do not give the
-- identity owner general tenant UPDATE authority.
GRANT SELECT (tenant_id, status)
    ON TABLE public.jas_si_tenants
    TO jas_si_customer_identity_owner;
GRANT UPDATE (provisioning_lock_version)
    ON TABLE public.jas_si_tenants
    TO jas_si_customer_identity_owner;

DROP POLICY IF EXISTS jas_si_tenants_customer_identity_owner_lock
    ON public.jas_si_tenants;
CREATE POLICY jas_si_tenants_customer_identity_owner_lock
    ON public.jas_si_tenants
    FOR UPDATE
    TO jas_si_customer_identity_owner
    USING (true)
    WITH CHECK (true);
