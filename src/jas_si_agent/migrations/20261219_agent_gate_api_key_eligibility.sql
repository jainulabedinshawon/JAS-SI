-- Require a live, non-revoked, task-write-scoped API key before opening
-- the bounded Staging Agent gate. This migration is Staging-only.
-- Applying it does NOT open a gate or create/modify API keys.

DO $preflight$
BEGIN
    IF pg_catalog.to_regclass('public.jas_si_api_keys') IS NULL
       OR pg_catalog.to_regclass('public.jas_si_agent_one_time_gate') IS NULL
       OR pg_catalog.to_regprocedure(
          'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)'
       ) IS NULL THEN
        RAISE EXCEPTION 'API-key and one-time gate migrations must be applied first';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='jas_si_customer_key_owner'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='jas_si_agent_task_owner'
    ) THEN
        RAISE EXCEPTION 'Customer-key and Agent task owner roles are required';
    END IF;
END
$preflight$;

-- Keep API-key table access inside its existing owner boundary. The helper
-- returns only an eligibility boolean; it never exposes key metadata or digest.
-- Mirror the existing task-owner migration pattern: temporary DDL authority
-- only for function creation, then revoke it before leaving this migration.
SET LOCAL ROLE neondb_owner;
GRANT CREATE ON SCHEMA public TO jas_si_customer_key_owner;
RESET ROLE;
SET LOCAL ROLE jas_si_customer_key_owner;
CREATE OR REPLACE FUNCTION public.jas_si_agent_api_key_gate_eligible(
    p_api_key_id uuid
) RETURNS boolean
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path=pg_catalog
AS $function$
    SELECT COALESCE((
        SELECT k.status='active'
           AND k.revoked_at IS NULL
           AND (k.expires_at IS NULL OR k.expires_at > pg_catalog.clock_timestamp())
           AND k.scopes @> ARRAY['agent:tasks:write']::text[]
          FROM public.jas_si_api_keys AS k
         WHERE k.key_id=p_api_key_id
    ),false);
$function$;
REVOKE ALL ON FUNCTION public.jas_si_agent_api_key_gate_eligible(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_api_key_gate_eligible(uuid)
    TO jas_si_agent_task_owner;
RESET ROLE;
SET LOCAL ROLE neondb_owner;
REVOKE CREATE ON SCHEMA public FROM jas_si_customer_key_owner;
RESET ROLE;

-- The existing gate opener remains owned by task_owner and remains callable
-- only by the separately protected Staging database operator (neondb_owner).
-- Earlier lifecycle migrations revoke their temporary CREATE grant, so restore
-- it only around this function replacement and revoke it immediately afterward.
SET LOCAL ROLE neondb_owner;
GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
RESET ROLE;
SET LOCAL ROLE jas_si_agent_task_owner;
CREATE OR REPLACE FUNCTION public.jas_si_agent_one_time_gate_open(
    p_api_key_id uuid,
    p_commit_sha text,
    p_path text,
    p_ttl_minutes integer DEFAULT 60
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path=pg_catalog
AS $function$
BEGIN
    IF p_api_key_id IS NULL
       OR p_commit_sha IS NULL OR p_commit_sha !~ '^[0-9a-f]{40}$'
       OR p_path IS NULL OR pg_catalog.length(p_path) NOT BETWEEN 1 AND 500
       OR pg_catalog.left(p_path,1)='/'
       OR pg_catalog.strpos(p_path,pg_catalog.chr(92))>0
       OR p_path ~ '(^|/)\.\.?(/|$)'
       OR p_ttl_minutes IS NULL OR p_ttl_minutes NOT BETWEEN 1 AND 60 THEN
        RAISE EXCEPTION 'Invalid one-time Staging gate scope'
            USING ERRCODE='22023';
    END IF;

    IF NOT public.jas_si_agent_api_key_gate_eligible(p_api_key_id) THEN
        RAISE EXCEPTION 'Gate requires an active, unexpired API key with agent:tasks:write scope'
            USING ERRCODE='42501';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(72193,1);
    IF EXISTS (
        SELECT 1 FROM public.jas_si_agent_one_time_gate
         WHERE state IN ('open','consumed')
    ) THEN
        RAISE EXCEPTION 'An earlier one-time gate generation must be closed first'
            USING ERRCODE='55000';
    END IF;

    INSERT INTO public.jas_si_agent_one_time_gate (
        state,expires_at,allowed_task_type,allowed_repository,
        allowed_commit_sha,allowed_api_key_id,allowed_path
    ) VALUES (
        'open',pg_catalog.clock_timestamp()+pg_catalog.make_interval(mins=>p_ttl_minutes),
        'github.read_repository','jainulabedinshawon/JAS-SI',
        p_commit_sha,p_api_key_id,p_path
    );
    RETURN true;
END;
$function$;
RESET ROLE;
SET LOCAL ROLE neondb_owner;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;
RESET ROLE;

-- ACL changes must be issued by each function's owner. The eligibility
-- helper's PUBLIC revoke was already applied while acting as customer_key_owner.
SET LOCAL ROLE jas_si_agent_task_owner;
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_open(uuid,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)
    TO neondb_owner;
RESET ROLE;

DO $verify$
BEGIN
    IF pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_api_key_gate_eligible(uuid)'::regprocedure
    )) <> 'jas_si_customer_key_owner'
    OR pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)'::regprocedure
    )) <> 'jas_si_agent_task_owner' THEN
        RAISE EXCEPTION 'Gate eligibility function ownership is invalid';
    END IF;

    IF NOT pg_catalog.has_function_privilege(
        'jas_si_agent_task_owner',
        'public.jas_si_agent_api_key_gate_eligible(uuid)',
        'EXECUTE'
    ) OR pg_catalog.has_function_privilege(
        'jas_si_runtime',
        'public.jas_si_agent_api_key_gate_eligible(uuid)',
        'EXECUTE'
    ) OR pg_catalog.has_function_privilege(
        'jas_si_runtime',
        'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Gate eligibility/open privileges exceed the intended boundary';
    END IF;

    IF pg_catalog.has_table_privilege(
        'jas_si_agent_task_owner','public.jas_si_api_keys','SELECT'
    ) OR pg_catalog.has_table_privilege(
        'jas_si_runtime','public.jas_si_api_keys','SELECT'
    ) THEN
        RAISE EXCEPTION 'Agent task/runtime roles must not gain direct API-key table access';
    END IF;
END
$verify$;
