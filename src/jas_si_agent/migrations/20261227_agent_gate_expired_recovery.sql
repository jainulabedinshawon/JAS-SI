-- Recover an expired, unconsumed Staging gate without rewriting history.
-- This migration changes code only. It does not mutate existing gate rows,
-- open a gate, dispatch a task, or affect Production.

DO $preflight$
BEGIN
    IF pg_catalog.to_regclass('public.jas_si_agent_one_time_gate') IS NULL
       OR pg_catalog.to_regprocedure('public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)') IS NULL
       OR pg_catalog.to_regprocedure('public.jas_si_agent_api_key_gate_eligible(uuid)') IS NULL
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='jas_si_agent_task_owner') THEN
        RAISE EXCEPTION 'One-time gate generation and API-key eligibility migrations are required';
    END IF;
END
$preflight$;

-- The function owner retains the SECURITY DEFINER boundary. CREATE is granted
-- only for this replacement and revoked immediately after.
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
DECLARE
    v_gate_id integer;
    v_gate_state text;
    v_gate_expires_at timestamptz;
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

    -- Serialize gate administration with the same transaction-scoped lock used
    -- by prior generations, then lock the sole active generation.
    PERFORM pg_catalog.pg_advisory_xact_lock(72193,1);
    SELECT gate_id,state,expires_at
      INTO v_gate_id,v_gate_state,v_gate_expires_at
      FROM public.jas_si_agent_one_time_gate
     WHERE state IN ('open','consumed')
     ORDER BY gate_id DESC
     LIMIT 1
     FOR UPDATE;

    IF FOUND THEN
        IF v_gate_state='open'
           AND v_gate_expires_at <= pg_catalog.clock_timestamp() THEN
            -- Append-only guard permits only this lifecycle transition.
            UPDATE public.jas_si_agent_one_time_gate
               SET state='closed',closed_at=pg_catalog.clock_timestamp()
             WHERE gate_id=v_gate_id AND state='open';
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Expired gate generation changed during recovery'
                    USING ERRCODE='40001';
            END IF;
        ELSE
            -- Never auto-close a consumed gate or an unexpired open gate.
            RAISE EXCEPTION 'An active one-time gate generation must be closed first'
                USING ERRCODE='55000';
        END IF;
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

SET LOCAL ROLE jas_si_agent_task_owner;
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_open(uuid,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)
    TO neondb_owner;
RESET ROLE;

DO $verify$
BEGIN
    IF pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)'::regprocedure
    )) <> 'jas_si_agent_task_owner'
    OR NOT pg_catalog.has_function_privilege(
        'neondb_owner',
        'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)',
        'EXECUTE'
    )
    OR pg_catalog.has_function_privilege(
        'jas_si_runtime',
        'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)',
        'EXECUTE'
    )
    OR pg_catalog.has_table_privilege(
        'jas_si_runtime','public.jas_si_agent_one_time_gate','SELECT'
    )
    OR pg_catalog.has_table_privilege(
        'jas_si_runtime','public.jas_si_agent_one_time_gate','UPDATE'
    ) THEN
        RAISE EXCEPTION 'Expired-gate recovery changed the protected gate boundary';
    END IF;
END
$verify$;
