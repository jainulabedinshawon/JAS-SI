-- Restore the customer identity owner's active-tenant lookup boundary.
-- customer_issue_link() and customer_consume_link() must lock only active
-- tenants. The existing UPDATE policy is not a SELECT policy, so a
-- SECURITY DEFINER SELECT ... FOR SHARE sees no tenant rows under RLS.
-- Keep visibility restricted to active tenants and do not grant table-wide
-- SELECT or any additional tenant columns.

DROP POLICY IF EXISTS jas_si_tenants_customer_identity_owner_read_active
    ON public.jas_si_tenants;

CREATE POLICY jas_si_tenants_customer_identity_owner_read_active
    ON public.jas_si_tenants
    FOR SELECT
    TO jas_si_customer_identity_owner
    USING (status = 'active');

DO $assert$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_policies
         WHERE schemaname='public'
           AND tablename='jas_si_tenants'
           AND policyname='jas_si_tenants_customer_identity_owner_read_active'
           AND cmd='SELECT'
           AND roles @> ARRAY['jas_si_customer_identity_owner']::name[]
           AND pg_catalog.pg_get_expr(
                 (SELECT polqual FROM pg_catalog.pg_policy
                   WHERE polrelid='public.jas_si_tenants'::regclass
                     AND polname='jas_si_tenants_customer_identity_owner_read_active'),
                 'public.jas_si_tenants'::regclass
               ) = '((status)::text = ''active''::text)'
    ) THEN
        RAISE EXCEPTION 'Customer identity active-tenant SELECT policy is missing or too broad';
    END IF;

    IF pg_catalog.has_table_privilege(
        'jas_si_customer_identity_owner','public.jas_si_tenants','SELECT'
    ) OR NOT pg_catalog.has_column_privilege(
        'jas_si_customer_identity_owner','public.jas_si_tenants','tenant_id','SELECT'
    ) OR NOT pg_catalog.has_column_privilege(
        'jas_si_customer_identity_owner','public.jas_si_tenants','status','SELECT'
    ) THEN
        RAISE EXCEPTION 'Customer identity tenant SELECT column boundary is invalid';
    END IF;
END
$assert$;
