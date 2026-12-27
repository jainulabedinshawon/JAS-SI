-- Automatically retire only expired, unconsumed Staging gate generations.
-- Consumed generations remain active until explicitly closed; this protects an
-- in-flight task lifecycle from being superseded.
-- Applying this migration does NOT open a gate or mutate Production.

DO $block$
BEGIN
    IF pg_catalog.to_regclass('public.jas_si_agent_one_time_gate') IS NULL
       OR pg_catalog.to_regprocedure(
          'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)'
       ) IS NULL
       OR pg_catalog.to_regprocedure(
          'public.jas_si_agent_one_time_gate_guard_history()'
       ) IS NULL THEN
        RAISE EXCEPTION 'Append-only Agent gate generations must be installed first';
    END IF;
END
$block$;

-- The SECURITY DEFINER opener is owned by jas_si_agent_task_owner. Temporarily
-- restore its schema CREATE privilege while replacing that routine.
GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_agent_one_time_gate_open(
    p_api_key_id uuid,
    p_commit_sha text,
    p_path text,
    p_ttl_minutes integer DEFAULT 60
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_expired_gate_id integer;
BEGIN
    IF p_api_key_id IS NULL
       OR p_commit_sha IS NULL OR p_commit_sha !~ '^[0-9a-f]{40}$'
       OR p_path IS NULL OR pg_catalog.length(p_path) NOT BETWEEN 1 AND 500
       OR pg_catalog.left(p_path,1)='/'
       OR pg_catalog.strpos(p_path,pg_catalog.chr(92))>0
       OR p_path ~ '(^|/)\\.\\.?(/|$)'
       OR p_ttl_minutes IS NULL OR p_ttl_minutes NOT BETWEEN 1 AND 60 THEN
        RAISE EXCEPTION 'Invalid one-time Staging gate scope'
            USING ERRCODE='22023';
    END IF;

    -- Serialize generation recovery and opening. The partial unique index
    -- independently guarantees at most one open/consumed generation.
    PERFORM pg_catalog.pg_advisory_xact_lock(72193, 1);

    -- An expired open generation has never been consumed, so it is safe to
    -- retire it. The append-only history trigger permits this exact transition.
    SELECT gate_id INTO v_expired_gate_id
      FROM public.jas_si_agent_one_time_gate
     WHERE state='open'
       AND expires_at <= pg_catalog.clock_timestamp()
     ORDER BY gate_id DESC
     LIMIT 1
     FOR UPDATE;

    IF v_expired_gate_id IS NOT NULL THEN
        UPDATE public.jas_si_agent_one_time_gate
           SET state='closed',closed_at=pg_catalog.clock_timestamp()
         WHERE gate_id=v_expired_gate_id AND state='open'
           AND expires_at <= pg_catalog.clock_timestamp();
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Expired one-time gate changed during recovery'
                USING ERRCODE='40001';
        END IF;
    END IF;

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
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $verify$
BEGIN
    IF pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)'::regprocedure
    )) <> 'jas_si_agent_task_owner' THEN
        RAISE EXCEPTION 'One-time gate opener SECURITY DEFINER owner changed';
    END IF;
    IF NOT pg_catalog.has_function_privilege(
        'neondb_owner',
        'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Gate administrator lost opener execution privilege';
    END IF;
    IF pg_catalog.has_function_privilege(
        'jas_si_runtime',
        'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Runtime role must not administer one-time gates';
    END IF;
END
$verify$;
