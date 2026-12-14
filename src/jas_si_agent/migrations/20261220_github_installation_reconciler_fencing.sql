-- Fence GitHub Installation reconciliation across external API calls.
-- A claim token plus monotonic fence is required for every apply/failure write.
-- The reconciler capability role is NOLOGIN; environment-specific LOGIN
-- provisioning and SET ROLE membership remain deployment-owned.
DO $preflight$
BEGIN
    IF pg_catalog.to_regclass('public.jas_si_github_installation_claims') IS NULL
       OR pg_catalog.to_regclass('public.jas_si_github_app_installations') IS NULL
       OR pg_catalog.to_regclass('public.jas_si_github_app_installation_repositories') IS NULL
       OR pg_catalog.to_regclass('public.jas_si_tenants') IS NULL
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='jas_si_agent_task_owner')
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='jas_si_customer_identity_owner')
       OR pg_catalog.pg_get_userbyid((
            SELECT relowner FROM pg_catalog.pg_class
             WHERE oid='public.jas_si_github_installation_claims'::regclass
          ))<>'jas_si_customer_identity_owner'
       OR pg_catalog.pg_get_userbyid((
            SELECT relowner FROM pg_catalog.pg_class
             WHERE oid='public.jas_si_github_app_installations'::regclass
          ))<>'jas_si_agent_task_owner'
       OR pg_catalog.pg_get_userbyid((
            SELECT relowner FROM pg_catalog.pg_class
             WHERE oid='public.jas_si_github_app_installation_repositories'::regclass
          ))<>'jas_si_agent_task_owner' THEN
        RAISE EXCEPTION 'GitHub Installation reconciliation prerequisites are missing';
    END IF;
END
$preflight$;

DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='jas_si_github_reconciler') THEN
        CREATE ROLE jas_si_github_reconciler
            NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='jas_si_github_reconciler'
           AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
                OR rolreplication OR rolbypassrls OR rolinherit)
    ) THEN
        RAISE EXCEPTION 'GitHub reconciler capability role has unsafe attributes';
    END IF;
END
$role$;

GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;
ALTER TABLE public.jas_si_github_app_installation_repositories
    ADD COLUMN IF NOT EXISTS github_repository_id bigint,
    ADD COLUMN IF NOT EXISTS is_private boolean;
CREATE UNIQUE INDEX IF NOT EXISTS jas_si_github_repository_id_active_global_unique
    ON public.jas_si_github_app_installation_repositories(github_repository_id)
    WHERE github_repository_id IS NOT NULL AND status='active';
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

-- Do not silently bless pre-existing active bindings that lack an immutable
-- GitHub repository ID. Such rows must be independently reconciled first.
-- FORCE RLS and table ACLs require the owning capability role for this read.
GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;
DO $legacy_repository_guard$
BEGIN
    IF EXISTS (
        SELECT 1
          FROM public.jas_si_github_app_installation_repositories
         WHERE status='active' AND github_repository_id IS NULL
    ) THEN
        RAISE EXCEPTION 'Active GitHub repository bindings require verified repository IDs before fencing migration';
    END IF;
END
$legacy_repository_guard$;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

GRANT CREATE ON SCHEMA public TO jas_si_customer_identity_owner;
SET LOCAL ROLE jas_si_customer_identity_owner;
ALTER TABLE public.jas_si_github_installation_claims
    ADD COLUMN IF NOT EXISTS reconcile_attempt_count integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS reconcile_next_attempt_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    ADD COLUMN IF NOT EXISTS reconcile_exhausted_at timestamptz,
    ADD COLUMN IF NOT EXISTS reconciled_at timestamptz,
    ADD COLUMN IF NOT EXISTS reconcile_claim_token uuid,
    ADD COLUMN IF NOT EXISTS reconcile_lease_expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS reconcile_fence bigint NOT NULL DEFAULT 0;

-- The original Mainline claim migration intentionally allowed only pending
-- claims. Reconciliation now needs terminal states as well.
DO $status_constraint$
DECLARE v_constraint record;
BEGIN
    FOR v_constraint IN
        SELECT conname
          FROM pg_catalog.pg_constraint
         WHERE conrelid='public.jas_si_github_installation_claims'::regclass
           AND contype='c'
           AND pg_catalog.pg_get_constraintdef(oid) ILIKE '%status%'
           AND pg_catalog.pg_get_constraintdef(oid) ILIKE '%pending_reconciliation%'
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER TABLE public.jas_si_github_installation_claims DROP CONSTRAINT %I',
            v_constraint.conname
        );
    END LOOP;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE conrelid='public.jas_si_github_installation_claims'::regclass
           AND conname='jas_si_github_installation_claims_reconcile_status_check'
    ) THEN
        ALTER TABLE public.jas_si_github_installation_claims
            ADD CONSTRAINT jas_si_github_installation_claims_reconcile_status_check
            CHECK (status IN (
                'pending_reconciliation','active','revoked','suspended','needs_review'
            ));
    END IF;
END
$status_constraint$;

DO $constraint$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE conrelid='public.jas_si_github_installation_claims'::regclass
           AND conname='jas_si_github_installation_claim_lease_pair'
    ) THEN
        ALTER TABLE public.jas_si_github_installation_claims
            ADD CONSTRAINT jas_si_github_installation_claim_lease_pair
            CHECK ((reconcile_claim_token IS NULL)=(reconcile_lease_expires_at IS NULL));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE conrelid='public.jas_si_github_installation_claims'::regclass
           AND conname='jas_si_github_installation_claim_fence_nonnegative'
    ) THEN
        ALTER TABLE public.jas_si_github_installation_claims
            ADD CONSTRAINT jas_si_github_installation_claim_fence_nonnegative
            CHECK (reconcile_fence>=0);
    END IF;
END
$constraint$;

-- The claims table is owned by the customer identity boundary, not the
-- agent task owner. Add only the narrow owner-mediated ACL and RLS policy.
GRANT CREATE ON SCHEMA public TO jas_si_customer_identity_owner;
SET LOCAL ROLE jas_si_customer_identity_owner;
GRANT SELECT,UPDATE ON public.jas_si_github_installation_claims
    TO jas_si_agent_task_owner;
DROP POLICY IF EXISTS jas_si_github_installation_claims_reconciler
    ON public.jas_si_github_installation_claims;
CREATE POLICY jas_si_github_installation_claims_reconciler
    ON public.jas_si_github_installation_claims
    FOR ALL TO jas_si_agent_task_owner USING (true) WITH CHECK (true);
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_customer_identity_owner;

GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;

DROP FUNCTION IF EXISTS public.jas_si_github_installation_claim_pending(integer);
CREATE OR REPLACE FUNCTION public.jas_si_github_installation_claim_pending(
    p_limit integer DEFAULT 10,
    p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    installation_id bigint,
    attempt_count integer,
    claim_token uuid,
    lease_expires_at timestamptz,
    reconcile_fence bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_github_reconciler','MEMBER') THEN
        RAISE EXCEPTION 'GitHub reconciler identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 50
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 15 AND 600 THEN
        RAISE EXCEPTION 'Invalid GitHub Installation reconciliation claim bounds'
            USING ERRCODE='22023';
    END IF;

    UPDATE public.jas_si_github_installation_claims c
       SET status='needs_review',
           reconcile_exhausted_at=v_now,
           reconcile_claim_token=NULL,
           reconcile_lease_expires_at=NULL
     WHERE c.status='pending_reconciliation'
       AND c.reconcile_attempt_count>=10
       AND c.reconcile_next_attempt_at<=v_now
       AND (c.reconcile_lease_expires_at IS NULL OR c.reconcile_lease_expires_at<=v_now);

    RETURN QUERY
    WITH candidates AS (
        SELECT c.claim_id
          FROM public.jas_si_github_installation_claims c
          JOIN public.jas_si_tenants t ON t.tenant_id=c.tenant_id
         WHERE c.status='pending_reconciliation'
           AND c.reconcile_attempt_count<10
           AND c.reconcile_next_attempt_at<=v_now
           AND (c.reconcile_lease_expires_at IS NULL OR c.reconcile_lease_expires_at<=v_now)
           AND t.status='active'
         ORDER BY c.proof_verified_at,c.claim_id
         LIMIT p_limit
         FOR UPDATE OF c SKIP LOCKED
    )
    UPDATE public.jas_si_github_installation_claims c
       SET reconcile_attempt_count=c.reconcile_attempt_count+1,
           reconcile_fence=c.reconcile_fence+1,
           reconcile_claim_token=pg_catalog.gen_random_uuid(),
           reconcile_lease_expires_at=v_now+pg_catalog.make_interval(secs=>p_lease_seconds),
           reconcile_next_attempt_at=v_now+pg_catalog.make_interval(secs=>p_lease_seconds)
      FROM candidates q
     WHERE c.claim_id=q.claim_id
    RETURNING c.installation_id,c.reconcile_attempt_count,
              c.reconcile_claim_token,c.reconcile_lease_expires_at,c.reconcile_fence;
END;
$function$;

DROP FUNCTION IF EXISTS public.jas_si_github_installation_reconcile_apply(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
);
CREATE OR REPLACE FUNCTION public.jas_si_github_installation_reconcile_apply(
    p_installation_id bigint,
    p_claim_token uuid,
    p_reconcile_fence bigint,
    p_app_id bigint,
    p_account_id bigint,
    p_account_login text,
    p_account_type text,
    p_suspended boolean,
    p_missing boolean,
    p_repositories jsonb
) RETURNS TABLE(claim_status text,installation_status text,repository_count integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_claim public.jas_si_github_installation_claims%ROWTYPE;
    v_tenant_active boolean;
    v_repo jsonb;
    v_repo_count integer:=0;
    v_repo_updated integer:=0;
    v_repo_id bigint;
    v_repo_name text;
    v_now timestamptz;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_github_reconciler','MEMBER') THEN
        RAISE EXCEPTION 'GitHub reconciler identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_installation_id IS NULL OR p_installation_id<=0
       OR p_claim_token IS NULL OR p_reconcile_fence IS NULL OR p_reconcile_fence<=0
       OR p_missing IS NULL OR p_suspended IS NULL
       OR (p_missing AND (p_suspended OR p_repositories IS DISTINCT FROM '[]'::jsonb))
       OR (NOT p_missing AND (
           p_app_id IS NULL OR p_app_id<=0
           OR p_account_id IS NULL OR p_account_id<=0
           OR p_account_login IS NULL
           OR p_account_login !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$'
           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
           OR p_repositories IS NULL
           OR pg_catalog.jsonb_typeof(p_repositories)<>'array'
           OR pg_catalog.jsonb_array_length(p_repositories)>10000
       )) THEN
        RAISE EXCEPTION 'Invalid authoritative GitHub Installation snapshot'
            USING ERRCODE='22023';
    END IF;

    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NO_CLAIM'::text,'UNCHANGED'::text,0;
        RETURN;
    END IF;
    -- Capture time only after the row lock is acquired. Otherwise a call
    -- blocked on a concurrent transaction could validate an expired lease
    -- using a timestamp from before the lock wait.
    v_now:=pg_catalog.clock_timestamp();
    IF v_claim.status<>'pending_reconciliation'
       OR v_claim.reconcile_claim_token IS DISTINCT FROM p_claim_token
       OR v_claim.reconcile_fence IS DISTINCT FROM p_reconcile_fence
       OR v_claim.reconcile_lease_expires_at IS NULL
       OR v_claim.reconcile_lease_expires_at<=v_now THEN
        RAISE EXCEPTION 'Stale or expired GitHub Installation reconciliation claim'
            USING ERRCODE='55000';
    END IF;

    IF p_missing THEN
        UPDATE public.jas_si_github_installation_claims
           SET status='revoked',reconciled_at=v_now,
               reconcile_claim_token=NULL,reconcile_lease_expires_at=NULL
         WHERE claim_id=v_claim.claim_id;
        UPDATE public.jas_si_github_app_installations
           SET status='revoked',verified_at=NULL,updated_at=v_now
         WHERE installation_id=p_installation_id;
        UPDATE public.jas_si_github_app_installation_repositories
           SET status='revoked',verified_at=NULL,updated_at=v_now
         WHERE installation_id=p_installation_id;
        RETURN QUERY SELECT 'revoked'::text,'revoked'::text,0;
        RETURN;
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RAISE EXCEPTION 'GitHub App or account identity differs from pending ownership proof'
            USING ERRCODE='23505';
    END IF;

    IF p_suspended THEN
        UPDATE public.jas_si_github_installation_claims
           SET status='suspended',reconciled_at=v_now,
               reconcile_claim_token=NULL,reconcile_lease_expires_at=NULL
         WHERE claim_id=v_claim.claim_id;
        UPDATE public.jas_si_github_app_installations
           SET status='revoked',verified_at=NULL,updated_at=v_now
         WHERE installation_id=p_installation_id;
        UPDATE public.jas_si_github_app_installation_repositories
           SET status='revoked',verified_at=NULL,updated_at=v_now
         WHERE installation_id=p_installation_id;
        RETURN QUERY SELECT 'suspended'::text,'revoked'::text,0;
        RETURN;
    END IF;

    SELECT (t.status='active') INTO v_tenant_active
      FROM public.jas_si_tenants t WHERE t.tenant_id=v_claim.tenant_id;
    IF NOT FOUND OR v_tenant_active IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Installation claim tenant is not active' USING ERRCODE='55000';
    END IF;

    -- Reject duplicate repository IDs or case-insensitive names before mutation.
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) AS e(value)
         GROUP BY e.value->>'id'
        HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) AS e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name')
        HAVING count(*)>1
    ) THEN
        RAISE EXCEPTION 'Duplicate repository identity in authoritative snapshot'
            USING ERRCODE='22023';
    END IF;

    INSERT INTO public.jas_si_github_app_installations(
        installation_id,tenant_id,account_login,status,verified_at,updated_at
    ) VALUES (
        p_installation_id,v_claim.tenant_id,p_account_login,'active',v_now,v_now
    ) ON CONFLICT (installation_id) DO UPDATE
      SET account_login=EXCLUDED.account_login,status='active',
          verified_at=EXCLUDED.verified_at,updated_at=EXCLUDED.updated_at
      WHERE public.jas_si_github_app_installations.tenant_id=EXCLUDED.tenant_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'GitHub Installation is already bound to another tenant'
            USING ERRCODE='23505';
    END IF;

    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean'
           OR (v_repo->>'id')::numeric>9223372036854775807 THEN
            RAISE EXCEPTION 'Invalid repository in authoritative GitHub snapshot'
                USING ERRCODE='22023';
        END IF;
        v_repo_id:=(v_repo->>'id')::bigint;
        v_repo_name:=v_repo->>'full_name';
        -- Reject a repository ID already bound under a different name,
        -- Installation, or tenant before the name-keyed upsert.
        IF EXISTS (
            SELECT 1
              FROM public.jas_si_github_app_installation_repositories existing
             WHERE existing.github_repository_id=v_repo_id
               AND (existing.installation_id<>p_installation_id
                    OR existing.tenant_id<>v_claim.tenant_id)
        ) THEN
            RAISE EXCEPTION 'GitHub repository ID is already associated with another tenant or Installation'
                USING ERRCODE='23505';
        END IF;

        -- Repository ID is immutable across GitHub renames. Update the
        -- existing row in place: the tenant/name unique index is case-insensitive
        -- and includes revoked rows, so revoke+insert breaks case-only renames.
        -- The immutable ID and installation/tenant predicates prevent reassignment.
        UPDATE public.jas_si_github_app_installation_repositories existing
           SET repository_full_name=v_repo_name,status='active',
               verified_at=v_now,is_private=(v_repo->>'private')::boolean,
               updated_at=v_now
         WHERE existing.github_repository_id=v_repo_id
           AND existing.installation_id=p_installation_id
           AND existing.tenant_id=v_claim.tenant_id
           AND existing.repository_full_name<>v_repo_name;
        GET DIAGNOSTICS v_repo_updated=ROW_COUNT;

        -- A renamed repository was updated in place above. Do not insert a
        -- second active row with the same immutable GitHub repository ID.
        -- Unchanged names and previously revoked rows use the name-keyed upsert.
        IF v_repo_updated=0 THEN
            INSERT INTO public.jas_si_github_app_installation_repositories(
                installation_id,tenant_id,repository_full_name,status,verified_at,
                github_repository_id,is_private,updated_at
            ) VALUES (
                p_installation_id,v_claim.tenant_id,v_repo_name,'active',v_now,
                v_repo_id,(v_repo->>'private')::boolean,v_now
            ) ON CONFLICT (installation_id,repository_full_name) DO UPDATE
              SET status='active',verified_at=EXCLUDED.verified_at,
                  github_repository_id=EXCLUDED.github_repository_id,
                  is_private=EXCLUDED.is_private,updated_at=EXCLUDED.updated_at
              WHERE public.jas_si_github_app_installation_repositories.tenant_id=EXCLUDED.tenant_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'GitHub repository is already bound to another tenant'
                    USING ERRCODE='23505';
            END IF;
        END IF;
        v_repo_count:=v_repo_count+1;
    END LOOP;

    UPDATE public.jas_si_github_app_installation_repositories r
       SET status='revoked',verified_at=NULL,updated_at=v_now
     WHERE r.installation_id=p_installation_id AND r.status='active'
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) incoming(value)
            WHERE incoming.value->>'full_name'=r.repository_full_name
       );

    UPDATE public.jas_si_github_installation_claims
       SET status='active',reconciled_at=v_now,
           reconcile_claim_token=NULL,reconcile_lease_expires_at=NULL
     WHERE claim_id=v_claim.claim_id;
    RETURN QUERY SELECT 'active'::text,'active'::text,v_repo_count;
END;
$function$;

CREATE OR REPLACE FUNCTION public.jas_si_github_installation_reconcile_fail(
    p_installation_id bigint,
    p_claim_token uuid,
    p_reconcile_fence bigint,
    p_error_code text,
    p_retry_seconds integer DEFAULT 30
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_claim public.jas_si_github_installation_claims%ROWTYPE;
    v_now timestamptz:=pg_catalog.clock_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_github_reconciler','MEMBER') THEN
        RAISE EXCEPTION 'GitHub reconciler identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_installation_id IS NULL OR p_installation_id<=0
       OR p_claim_token IS NULL OR p_reconcile_fence IS NULL OR p_reconcile_fence<=0
       OR p_error_code IS NULL OR p_error_code !~ '^[A-Z0-9_]{1,64}$'
       OR p_retry_seconds IS NULL OR p_retry_seconds NOT BETWEEN 5 AND 3600 THEN
        RAISE EXCEPTION 'Invalid GitHub Installation reconciliation failure input'
            USING ERRCODE='22023';
    END IF;

    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- Re-evaluate lease time after SELECT ... FOR UPDATE has completed.
    v_now:=pg_catalog.clock_timestamp();
    IF v_claim.status<>'pending_reconciliation'
       OR v_claim.reconcile_claim_token IS DISTINCT FROM p_claim_token
       OR v_claim.reconcile_fence IS DISTINCT FROM p_reconcile_fence
       OR v_claim.reconcile_lease_expires_at IS NULL
       OR v_claim.reconcile_lease_expires_at<=v_now THEN
        RETURN false;
    END IF;

    IF v_claim.reconcile_attempt_count>=10 THEN
        UPDATE public.jas_si_github_installation_claims
           SET status='needs_review',reconcile_exhausted_at=v_now,
               reconcile_claim_token=NULL,reconcile_lease_expires_at=NULL
         WHERE claim_id=v_claim.claim_id;
    ELSE
        UPDATE public.jas_si_github_installation_claims
           SET reconcile_next_attempt_at=v_now+pg_catalog.make_interval(secs=>p_retry_seconds),
               reconcile_claim_token=NULL,reconcile_lease_expires_at=NULL
         WHERE claim_id=v_claim.claim_id;
    END IF;
    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_claim_pending(integer,integer)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_github_installation_reconcile_apply(
    bigint,uuid,bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_github_installation_reconcile_fail(
    bigint,uuid,bigint,text,integer
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_claim_pending(integer,integer)
    TO jas_si_github_reconciler;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_reconcile_apply(
    bigint,uuid,bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_reconcile_fail(
    bigint,uuid,bigint,text,integer
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE
    v_claim oid;
    v_apply oid;
    v_fail oid;
BEGIN
    SELECT 'public.jas_si_github_installation_claim_pending(integer,integer)'::regprocedure,
           'public.jas_si_github_installation_reconcile_apply(bigint,uuid,bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure,
           'public.jas_si_github_installation_reconcile_fail(bigint,uuid,bigint,text,integer)'::regprocedure
      INTO v_claim,v_apply,v_fail;
    IF pg_catalog.pg_get_userbyid((SELECT proowner FROM pg_catalog.pg_proc WHERE oid=v_claim))
           <>'jas_si_agent_task_owner'
       OR pg_catalog.pg_get_userbyid((SELECT proowner FROM pg_catalog.pg_proc WHERE oid=v_apply))
           <>'jas_si_agent_task_owner'
       OR pg_catalog.pg_get_userbyid((SELECT proowner FROM pg_catalog.pg_proc WHERE oid=v_fail))
           <>'jas_si_agent_task_owner'
       OR EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc p
            WHERE p.oid IN (v_claim,v_apply,v_fail)
              AND (NOT p.prosecdef
                   OR NOT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[])
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_claim,'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_apply,'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_fail,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT')
       OR EXISTS (
           SELECT 1
             FROM pg_catalog.pg_proc p
             CROSS JOIN LATERAL pg_catalog.aclexplode(
                 COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
             ) acl
            WHERE p.oid IN (v_claim,v_apply,v_fail)
              AND acl.grantee=0
              AND acl.privilege_type='EXECUTE'
       )
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','UPDATE') THEN
        RAISE EXCEPTION 'GitHub Installation reconciliation fencing boundary is invalid';
    END IF;
END
$assert$;
