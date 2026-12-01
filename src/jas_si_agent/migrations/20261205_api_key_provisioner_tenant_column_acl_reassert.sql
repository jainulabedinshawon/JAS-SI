-- Reassert the provisioner's tenant row-lock boundary at the column ACL layer.
-- RLS constrains which tenant row is visible; it does not constrain which
-- columns may be changed within that row. Remove legacy table-wide grants and
-- restore only the SELECT/UPDATE columns required by atomic API-key issuance.

DO $preflight$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='jas_si_provisioner'
    ) THEN
        RAISE EXCEPTION 'Required jas_si_provisioner role is missing';
    END IF;
    IF pg_catalog.to_regclass('public.jas_si_tenants') IS NULL THEN
        RAISE EXCEPTION 'Required tenant table is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_attribute
         WHERE attrelid='public.jas_si_tenants'::regclass
           AND attname='provisioning_lock_version'
           AND attnum>0 AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'Tenant provisioning lock column is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname='public'
           AND tablename='jas_si_tenants'
           AND policyname='jas_si_provisioner_tenant_select'
           AND cmd='SELECT'
           AND 'jas_si_provisioner'=ANY(roles)
           AND pg_catalog.position('current_setting' in COALESCE(qual,''))>0
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname='public'
           AND tablename='jas_si_tenants'
           AND policyname='jas_si_provisioner_tenant_lock'
           AND cmd='UPDATE'
           AND 'jas_si_provisioner'=ANY(roles)
           AND pg_catalog.position('current_setting' in COALESCE(qual,''))>0
           AND pg_catalog.position('current_setting' in COALESCE(with_check,''))>0
    ) THEN
        RAISE EXCEPTION 'Tenant-scoped provisioner RLS policies must be installed first';
    END IF;
END
$preflight$;

-- Remove table-wide privileges. Column ACLs are independent and are cleared
-- explicitly below so legacy grants cannot survive this reassertion.
REVOKE ALL PRIVILEGES ON TABLE public.jas_si_tenants
    FROM jas_si_provisioner;

DO $revoke_columns$
DECLARE
    v_column text;
BEGIN
    FOR v_column IN
        SELECT a.attname
          FROM pg_catalog.pg_attribute a
         WHERE a.attrelid='public.jas_si_tenants'::regclass
           AND a.attnum>0 AND NOT a.attisdropped
    LOOP
        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES (%I) ON TABLE public.jas_si_tenants FROM jas_si_provisioner',
            v_column
        );
    END LOOP;
END
$revoke_columns$;

-- Keep only the inert row-lock capability; tenant status/business fields are
-- readable where required but are never writable by the provisioner.
GRANT SELECT (tenant_id,status)
    ON TABLE public.jas_si_tenants TO jas_si_provisioner;
GRANT UPDATE (provisioning_lock_version)
    ON TABLE public.jas_si_tenants TO jas_si_provisioner;

DO $assert_boundary$
DECLARE
    v_column text;
    v_can_select boolean;
    v_can_insert boolean;
    v_can_update boolean;
BEGIN
    IF pg_catalog.has_table_privilege(
        'jas_si_provisioner','public.jas_si_tenants','SELECT'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_provisioner','public.jas_si_tenants','INSERT'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_provisioner','public.jas_si_tenants','UPDATE'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_provisioner','public.jas_si_tenants','DELETE'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_provisioner','public.jas_si_tenants','TRUNCATE'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_provisioner','public.jas_si_tenants','REFERENCES'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_provisioner','public.jas_si_tenants','TRIGGER'
    ) THEN
        RAISE EXCEPTION 'jas_si_provisioner retains table-wide tenant privileges';
    END IF;

    FOR v_column IN
        SELECT a.attname
          FROM pg_catalog.pg_attribute a
         WHERE a.attrelid='public.jas_si_tenants'::regclass
           AND a.attnum>0 AND NOT a.attisdropped
    LOOP
        v_can_select := pg_catalog.has_column_privilege(
            'jas_si_provisioner','public.jas_si_tenants',v_column,'SELECT'
        );
        v_can_insert := pg_catalog.has_column_privilege(
            'jas_si_provisioner','public.jas_si_tenants',v_column,'INSERT'
        );
        v_can_update := pg_catalog.has_column_privilege(
            'jas_si_provisioner','public.jas_si_tenants',v_column,'UPDATE'
        );

        IF v_can_select IS DISTINCT FROM (v_column IN ('tenant_id','status'))
           OR v_can_insert
           OR v_can_update IS DISTINCT FROM (v_column='provisioning_lock_version') THEN
            RAISE EXCEPTION 'Unexpected provisioner tenant column ACL on %',v_column;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname='public'
           AND tablename='jas_si_tenants'
           AND 'jas_si_provisioner'=ANY(roles)
           AND cmd IN ('INSERT','ALL')
    ) THEN
        RAISE EXCEPTION 'jas_si_provisioner has an unexpected tenant INSERT/ALL policy';
    END IF;
END
$assert_boundary$;
