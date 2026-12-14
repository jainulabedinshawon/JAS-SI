-- A webhook is only a wake-up signal. A delivery can arrive after its
-- Installation claim was reconciled in an earlier worker cycle. Permit
-- acknowledgement only when a fresh authoritative GitHub snapshot exactly
-- matches the terminal, database-owned Installation/repository state.
GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_github_installation_snapshot_matches(
    p_installation_id bigint,
    p_app_id bigint,
    p_account_id bigint,
    p_account_login text,
    p_account_type text,
    p_suspended boolean,
    p_missing boolean,
    p_repositories jsonb
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_claim public.jas_si_github_installation_claims%ROWTYPE;
    v_tenant_id uuid;
    v_repo jsonb;
    v_repo_count integer;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_github_reconciler','MEMBER') THEN
        RAISE EXCEPTION 'GitHub reconciler identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_installation_id IS NULL OR p_installation_id<=0
       OR p_missing IS NULL OR p_suspended IS NULL
       OR p_repositories IS NULL
       OR pg_catalog.jsonb_typeof(p_repositories)<>'array'
       OR pg_catalog.jsonb_array_length(p_repositories)>10000
       OR (p_missing AND (p_suspended OR p_app_id IS NOT NULL
           OR p_account_id IS NOT NULL OR p_account_login IS NOT NULL
           OR p_account_type IS NOT NULL OR p_repositories<>'[]'::jsonb))
       OR (NOT p_missing AND (
           p_app_id IS NULL OR p_app_id<=0
           OR p_account_id IS NULL OR p_account_id<=0
           OR p_account_login IS NULL
           OR p_account_login !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$'
           OR pg_catalog.strpos(p_account_login,'--')>0
           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.strpos(pg_catalog.split_part(v_repo->>'full_name','/',1),'--')>0
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR pg_catalog.strpos(p_account_login,'--')>0
           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^(?![A-Za-z0-9-]*--)[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR pg_catalog.strpos(pg_catalog.split_part(v_repo->>'full_name','/',1),'--')>0
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR pg_catalog.strpos(p_account_login,'--')>0
           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^(?![A-Za-z0-9-]*--)[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;

           OR p_account_type IS NULL OR p_account_type NOT IN ('User','Organization')
       ))
       OR (p_suspended AND p_repositories<>'[]'::jsonb) THEN
        RETURN false;
    END IF;

    -- Serialize snapshot comparison with any concurrent reconciler apply.
    -- The apply routine locks this claim row before mutating Installation and
    -- repository bindings, so FOR SHARE keeps the verified DB snapshot stable
    -- until the caller's acknowledgement transaction commits.
    SELECT c.* INTO v_claim
      FROM public.jas_si_github_installation_claims c
     WHERE c.installation_id=p_installation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Exhausted claims require human review; never acknowledge them as a
    -- successful authoritative reconciliation.
    IF v_claim.status='needs_review' THEN
        RETURN false;
    END IF;

    IF p_missing THEN
        RETURN v_claim.status='revoked'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.app_id IS DISTINCT FROM p_app_id
       OR v_claim.github_account_id IS DISTINCT FROM p_account_id
       OR v_claim.github_account_login IS DISTINCT FROM p_account_login
       OR v_claim.github_account_type IS DISTINCT FROM p_account_type THEN
        RETURN false;
    END IF;

    IF p_suspended THEN
        RETURN v_claim.status='suspended'
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installations i
                WHERE i.installation_id=p_installation_id AND i.status='active'
           )
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_github_app_installation_repositories r
                WHERE r.installation_id=p_installation_id AND r.status='active'
           );
    END IF;

    IF v_claim.status<>'active' THEN
        RETURN false;
    END IF;

    SELECT i.tenant_id INTO v_tenant_id
      FROM public.jas_si_github_app_installations i
      JOIN public.jas_si_tenants t ON t.tenant_id=i.tenant_id
     WHERE i.installation_id=p_installation_id
       AND i.account_login=p_account_login
       AND i.status='active' AND i.verified_at IS NOT NULL
       AND t.status='active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    -- Validate every JSON repository before casting IDs or comparing sets.
    FOR v_repo IN SELECT value FROM pg_catalog.jsonb_array_elements(p_repositories)
    LOOP
        IF pg_catalog.jsonb_typeof(v_repo)<>'object'
           OR (v_repo->>'id') IS NULL
           OR (v_repo->>'id') !~ '^[1-9][0-9]{0,18}$'
           OR (v_repo->>'id')::numeric>9223372036854775807
           OR (v_repo->>'full_name') IS NULL
           OR (v_repo->>'full_name') !~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}$'
           OR pg_catalog.jsonb_typeof(v_repo->'private')<>'boolean' THEN
            RETURN false;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY e.value->>'id' HAVING count(*)>1
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         GROUP BY pg_catalog.lower(e.value->>'full_name') HAVING count(*)>1
    ) THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_array_length(p_repositories) INTO v_repo_count;
    IF v_repo_count<>(
        SELECT count(*)::integer
          FROM public.jas_si_github_app_installation_repositories r
         WHERE r.installation_id=p_installation_id AND r.tenant_id=v_tenant_id
           AND r.status='active' AND r.verified_at IS NOT NULL
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.jsonb_array_elements(p_repositories) e(value)
         WHERE NOT EXISTS (
             SELECT 1
               FROM public.jas_si_github_app_installation_repositories r
              WHERE r.installation_id=p_installation_id
                AND r.tenant_id=v_tenant_id
                AND r.github_repository_id=(e.value->>'id')::bigint
                AND r.repository_full_name=e.value->>'full_name'
                AND r.is_private=(e.value->>'private')::boolean
                AND r.status='active' AND r.verified_at IS NOT NULL
         )
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_installation_snapshot_matches(
    bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_installation_snapshot_matches(bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
    IF pg_catalog.pg_get_userbyid((SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           <>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
               (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
               pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc))
           )) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege('jas_si_github_reconciler',v_proc,'EXECUTE')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_installation_claims','SELECT') THEN
        RAISE EXCEPTION 'GitHub snapshot acknowledgement security boundary is invalid';
    END IF;
END
$assert$;
