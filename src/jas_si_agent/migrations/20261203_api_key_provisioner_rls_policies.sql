-- RLS is a security boundary, not a substitute for role hardening.
-- Existing deployments may have provisioner attributes created by older
-- bootstrap tooling; explicitly remove any RLS-bypass capability.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='jas_si_provisioner'
    ) THEN
        ALTER ROLE jas_si_provisioner
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE
            NOREPLICATION NOINHERIT;
    END IF;
END
$$;

-- Give the dedicated API-key provisioner narrowly scoped RLS access.
-- Column grants in 006 are necessary but do not override row-level security
-- enabled by the later API-key authentication boundary migration.
-- The provisioner may read/lock tenant state and append keys/idempotency rows,
-- but cannot alter tenant business fields or revoke/change existing keys.

ALTER TABLE public.jas_si_tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.jas_si_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.jas_si_api_key_provisioning_runs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS jas_si_provisioner_tenant_select
    ON public.jas_si_tenants;
CREATE POLICY jas_si_provisioner_tenant_select
    ON public.jas_si_tenants FOR SELECT
    TO jas_si_provisioner
    USING (
        tenant_id = NULLIF(
            current_setting('jas_si.tenant_id', true),
            ''
        )::uuid
    );

DROP POLICY IF EXISTS jas_si_provisioner_tenant_lock
    ON public.jas_si_tenants;
CREATE POLICY jas_si_provisioner_tenant_lock
    ON public.jas_si_tenants FOR UPDATE
    TO jas_si_provisioner
    USING (
        tenant_id = NULLIF(
            current_setting('jas_si.tenant_id', true),
            ''
        )::uuid
    )
    WITH CHECK (
        tenant_id = NULLIF(
            current_setting('jas_si.tenant_id', true),
            ''
        )::uuid
    );

-- The provisioner has no API-key SELECT grant and does not read key rows.
-- Do not create an RLS policy that suggests or enables broader access.

DROP POLICY IF EXISTS jas_si_provisioner_api_key_insert
    ON public.jas_si_api_keys;
CREATE POLICY jas_si_provisioner_api_key_insert
    ON public.jas_si_api_keys FOR INSERT
    TO jas_si_provisioner
    WITH CHECK (
        tenant_id = NULLIF(
            current_setting('jas_si.tenant_id', true),
            ''
        )::uuid
    );

-- Provisioning code appends idempotency rows but never reads them.
-- Remove the legacy broad SELECT grant from migration 006 so a compromised
-- provisioner cannot enumerate run IDs, key IDs, or tenant IDs across tenants.
DROP POLICY IF EXISTS jas_si_provisioner_run_select
    ON public.jas_si_api_key_provisioning_runs;
REVOKE SELECT ON public.jas_si_api_key_provisioning_runs
    FROM jas_si_provisioner;

DROP POLICY IF EXISTS jas_si_provisioner_run_insert
    ON public.jas_si_api_key_provisioning_runs;
CREATE POLICY jas_si_provisioner_run_insert
    ON public.jas_si_api_key_provisioning_runs FOR INSERT
    TO jas_si_provisioner
    WITH CHECK (
        tenant_id = NULLIF(
            current_setting('jas_si.tenant_id', true),
            ''
        )::uuid
    );

