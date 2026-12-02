-- One-time, bounded Staging submission gate for the JAS-SI Agent API.
-- The gate is consumed in the same PostgreSQL transaction as task creation.
-- This migration is intended for the Neon Staging branch only.
--
-- The only permitted test input is a public, read-only repository read of
-- README.md at the immutable Main commit recorded when this gate was approved.

DO $block$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='jas_si_agent_task_owner'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='jas_si_runtime'
    ) THEN
        RAISE EXCEPTION 'Agent task owner/runtime roles are required';
    END IF;
    IF pg_catalog.to_regclass('public.jas_si_agent_tasks') IS NULL
       OR pg_catalog.to_regprocedure(
          'public.jas_si_agent_task_create(uuid,uuid,bytea,text,bytea,text,jsonb,integer)'
       ) IS NULL THEN
        RAISE EXCEPTION 'Tenant-scoped agent task creation boundary is required';
    END IF;
END
$block$;

CREATE TABLE IF NOT EXISTS public.jas_si_agent_one_time_gate (
    gate_id smallint PRIMARY KEY CHECK (gate_id = 1),
    state text NOT NULL CHECK (state IN ('open','consumed','closed')),
    expires_at timestamptz NOT NULL,
    allowed_task_type text NOT NULL CHECK (allowed_task_type = 'github.read_repository'),
    allowed_repository text NOT NULL CHECK (allowed_repository = 'jainulabedinshawon/JAS-SI'),
    allowed_commit_sha text NOT NULL
        CHECK (allowed_commit_sha ~ '^[0-9a-f]{40}$'),
    allowed_api_key_id uuid NOT NULL,
    allowed_path text NOT NULL,
    consumed_task_id uuid,
    consumed_at timestamptz,
    closed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT jas_si_agent_one_time_gate_state_consistency CHECK (
        (state = 'open' AND consumed_task_id IS NULL AND consumed_at IS NULL AND closed_at IS NULL)
        OR (state = 'consumed' AND consumed_task_id IS NOT NULL AND consumed_at IS NOT NULL AND closed_at IS NULL)
        OR (state = 'closed' AND closed_at IS NOT NULL)
    )
);

REVOKE ALL PRIVILEGES ON TABLE public.jas_si_agent_one_time_gate
    FROM PUBLIC, jas_si_runtime, jas_si_provisioner;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.jas_si_agent_one_time_gate
    TO jas_si_agent_task_owner;
ALTER TABLE public.jas_si_agent_one_time_gate ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.jas_si_agent_one_time_gate FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS jas_si_agent_one_time_gate_owner_all
    ON public.jas_si_agent_one_time_gate;
CREATE POLICY jas_si_agent_one_time_gate_owner_all
    ON public.jas_si_agent_one_time_gate FOR ALL
    TO jas_si_agent_task_owner USING (true) WITH CHECK (true);

-- Provisioning is deliberately separate from migration replay because the
-- exact immutable commit and single allowed path are supplied by the approved
-- Staging task scope. No gate is opened by merely applying this migration.
SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_agent_one_time_gate_open(
    p_api_key_id uuid,
    p_commit_sha text,
    p_path text,
    p_ttl_minutes integer DEFAULT 60
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
BEGIN
    IF p_api_key_id IS NULL
       OR p_commit_sha IS NULL OR p_commit_sha !~ '^[0-9a-f]{40}
       OR p_path IS NULL OR length(p_path) NOT BETWEEN 1 AND 500
       OR p_path LIKE '/%' OR p_path LIKE '%\\%'
       OR p_path ~ '(^|/)\.\.?(/|$)'
       OR p_ttl_minutes IS NULL OR p_ttl_minutes NOT BETWEEN 1 AND 60 THEN
        RAISE EXCEPTION 'Invalid one-time Staging gate scope'
            USING ERRCODE='22023';
    END IF;
    INSERT INTO public.jas_si_agent_one_time_gate (
        gate_id,state,expires_at,allowed_task_type,allowed_repository,
        allowed_commit_sha,allowed_api_key_id,allowed_path
    ) VALUES (
        1,'open',clock_timestamp()+make_interval(mins=>p_ttl_minutes),
        'github.read_repository','jainulabedinshawon/JAS-SI',
        p_commit_sha,p_api_key_id,p_path
    );
    RETURN true;
END;
$function$;


CREATE OR REPLACE FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    p_task_id uuid,
    p_api_key_id uuid,
    p_candidate_digest bytea,
    p_idempotency_key text,
    p_request_hash bytea,
    p_task_type text,
    p_input_payload jsonb,
    p_max_attempts integer DEFAULT 3
) RETURNS TABLE(
    task_id uuid,status text,created boolean,task_type text,input_payload jsonb,
    result_payload jsonb,error_code text,attempt_count integer,max_attempts integer,
    created_at timestamptz,updated_at timestamptz,completed_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_gate public.jas_si_agent_one_time_gate%ROWTYPE;
    v_task record;
BEGIN
    SELECT * INTO v_gate
      FROM public.jas_si_agent_one_time_gate
     WHERE gate_id=1
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'One-time Staging task gate is not installed'
            USING ERRCODE='55000';
    END IF;
    IF v_gate.state NOT IN ('open','consumed')
       OR (v_gate.state='open' AND v_gate.expires_at <= clock_timestamp()) THEN
        RAISE EXCEPTION 'One-time Staging task gate is closed or expired'
            USING ERRCODE='55000';
    END IF;

    IF p_api_key_id IS DISTINCT FROM v_gate.allowed_api_key_id
       OR p_task_type IS DISTINCT FROM v_gate.allowed_task_type
       OR p_input_payload IS NULL
       OR jsonb_typeof(p_input_payload) <> 'object'
       OR p_input_payload->>'repository' IS DISTINCT FROM v_gate.allowed_repository
       OR p_input_payload->>'commit_sha' IS DISTINCT FROM v_gate.allowed_commit_sha
       OR p_input_payload->'paths' IS DISTINCT FROM jsonb_build_array(v_gate.allowed_path)
       OR (SELECT count(*) FROM jsonb_object_keys(p_input_payload)) <> 3 THEN
        RAISE EXCEPTION 'Task input is outside the one-time Staging gate allowlist'
            USING ERRCODE='42501';
    END IF;

    SELECT * INTO v_task
      FROM public.jas_si_agent_task_create(
        p_task_id,p_api_key_id,p_candidate_digest,p_idempotency_key,
        p_request_hash,p_task_type,p_input_payload,p_max_attempts
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Gated task creation returned no durable record';
    END IF;

    IF v_gate.state='open' THEN
        IF v_task.created IS NOT TRUE THEN
            RAISE EXCEPTION 'One-time gate cannot be consumed by a pre-existing task'
                USING ERRCODE='55000';
        END IF;
        UPDATE public.jas_si_agent_one_time_gate
           SET state='consumed',consumed_task_id=v_task.task_id,
               consumed_at=clock_timestamp()
         WHERE gate_id=1 AND state='open';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'One-time Staging task gate lost its open state'
                USING ERRCODE='40001';
        END IF;
    ELSIF v_task.created IS TRUE OR v_task.task_id IS DISTINCT FROM v_gate.consumed_task_id THEN
        RAISE EXCEPTION 'One-time gate permits only idempotent replay of its consumed task'
            USING ERRCODE='55000';
    END IF;

    RETURN QUERY SELECT v_task.task_id,v_task.status::text,v_task.created,
        v_task.task_type::text,v_task.input_payload,v_task.result_payload,
        v_task.error_code::text,v_task.attempt_count,v_task.max_attempts,
        v_task.created_at,v_task.updated_at,v_task.completed_at;
END;
$function$;

CREATE OR REPLACE FUNCTION public.jas_si_agent_one_time_gate_close()
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_state text;
BEGIN
    SELECT state INTO v_state
      FROM public.jas_si_agent_one_time_gate
     WHERE gate_id=1 FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF v_state='closed' THEN
        RETURN true;
    END IF;
    UPDATE public.jas_si_agent_one_time_gate
       SET state='closed',closed_at=clock_timestamp()
     WHERE gate_id=1;
    RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_open(uuid,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)
    TO neondb_owner;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    uuid,uuid,bytea,text,bytea,text,jsonb,integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_close() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    uuid,uuid,bytea,text,bytea,text,jsonb,integer
) TO jas_si_runtime;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_one_time_gate_close()
    TO neondb_owner;

RESET ROLE;

DO $block$
BEGIN
    IF pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_task_create_with_one_time_gate(uuid,uuid,bytea,text,bytea,text,jsonb,integer)'::regprocedure
    )) <> 'jas_si_agent_task_owner'
    OR pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_one_time_gate_close()'::regprocedure
    )) <> 'jas_si_agent_task_owner' THEN
        RAISE EXCEPTION 'One-time gate SECURITY DEFINER ownership is invalid';
    END IF;
    IF pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','SELECT')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','INSERT')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','UPDATE')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','DELETE')
       OR pg_catalog.has_function_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate_close()','EXECUTE') THEN
        RAISE EXCEPTION 'Runtime role has direct gate access or gate-close authority';
    END IF;
END
$block$;

       OR p_path IS NULL OR length(p_path) NOT BETWEEN 1 AND 500
       OR p_path LIKE '/%' OR p_path LIKE '%\\%'
       OR p_path ~ '(^|/)\.\.?(/|$)' OR position(chr(0) in p_path)>0
       OR p_ttl_minutes IS NULL OR p_ttl_minutes NOT BETWEEN 1 AND 60 THEN
        RAISE EXCEPTION 'Invalid one-time Staging gate scope'
            USING ERRCODE='22023';
    END IF;
    INSERT INTO public.jas_si_agent_one_time_gate (
        gate_id,state,expires_at,allowed_task_type,allowed_repository,
        allowed_commit_sha,allowed_path
    ) VALUES (
        1,'open',clock_timestamp()+make_interval(mins=>p_ttl_minutes),
        'github.read_repository','jainulabedinshawon/JAS-SI',
        p_commit_sha,p_path
    );
    RETURN true;
END;
$function$;


SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    p_task_id uuid,
    p_api_key_id uuid,
    p_candidate_digest bytea,
    p_idempotency_key text,
    p_request_hash bytea,
    p_task_type text,
    p_input_payload jsonb,
    p_max_attempts integer DEFAULT 3
) RETURNS TABLE(
    task_id uuid,status text,created boolean,task_type text,input_payload jsonb,
    result_payload jsonb,error_code text,attempt_count integer,max_attempts integer,
    created_at timestamptz,updated_at timestamptz,completed_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_gate public.jas_si_agent_one_time_gate%ROWTYPE;
    v_task record;
BEGIN
    SELECT * INTO v_gate
      FROM public.jas_si_agent_one_time_gate
     WHERE gate_id=1
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'One-time Staging task gate is not installed'
            USING ERRCODE='55000';
    END IF;
    IF v_gate.state NOT IN ('open','consumed')
       OR (v_gate.state='open' AND v_gate.expires_at <= clock_timestamp()) THEN
        RAISE EXCEPTION 'One-time Staging task gate is closed or expired'
            USING ERRCODE='55000';
    END IF;

    IF p_task_type IS DISTINCT FROM v_gate.allowed_task_type
       OR p_input_payload IS NULL
       OR jsonb_typeof(p_input_payload) <> 'object'
       OR p_input_payload->>'repository' IS DISTINCT FROM v_gate.allowed_repository
       OR p_input_payload->>'commit_sha' IS DISTINCT FROM v_gate.allowed_commit_sha
       OR p_input_payload->'paths' IS DISTINCT FROM jsonb_build_array(v_gate.allowed_path)
       OR (SELECT count(*) FROM jsonb_object_keys(p_input_payload)) <> 3 THEN
        RAISE EXCEPTION 'Task input is outside the one-time Staging gate allowlist'
            USING ERRCODE='42501';
    END IF;

    SELECT * INTO v_task
      FROM public.jas_si_agent_task_create(
        p_task_id,p_api_key_id,p_candidate_digest,p_idempotency_key,
        p_request_hash,p_task_type,p_input_payload,p_max_attempts
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Gated task creation returned no durable record';
    END IF;

    IF v_gate.state='open' THEN
        IF v_task.created IS NOT TRUE THEN
            RAISE EXCEPTION 'One-time gate cannot be consumed by a pre-existing task'
                USING ERRCODE='55000';
        END IF;
        UPDATE public.jas_si_agent_one_time_gate
           SET state='consumed',consumed_task_id=v_task.task_id,
               consumed_at=clock_timestamp()
         WHERE gate_id=1 AND state='open';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'One-time Staging task gate lost its open state'
                USING ERRCODE='40001';
        END IF;
    ELSIF v_task.created IS TRUE OR v_task.task_id IS DISTINCT FROM v_gate.consumed_task_id THEN
        RAISE EXCEPTION 'One-time gate permits only idempotent replay of its consumed task'
            USING ERRCODE='55000';
    END IF;

    RETURN QUERY SELECT v_task.task_id,v_task.status::text,v_task.created,
        v_task.task_type::text,v_task.input_payload,v_task.result_payload,
        v_task.error_code::text,v_task.attempt_count,v_task.max_attempts,
        v_task.created_at,v_task.updated_at,v_task.completed_at;
END;
$function$;

CREATE OR REPLACE FUNCTION public.jas_si_agent_one_time_gate_close()
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_updated integer;
BEGIN
    UPDATE public.jas_si_agent_one_time_gate
       SET state='closed',closed_at=COALESCE(closed_at,clock_timestamp())
     WHERE gate_id=1 AND state IN ('open','consumed');
    GET DIAGNOSTICS v_updated=ROW_COUNT;
    RETURN v_updated=1;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_open(text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_one_time_gate_open(text,text,integer)
    TO neondb_owner;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    uuid,uuid,bytea,text,bytea,text,jsonb,integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_close() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    uuid,uuid,bytea,text,bytea,text,jsonb,integer
) TO jas_si_runtime;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_one_time_gate_close()
    TO neondb_owner;

RESET ROLE;

DO $block$
BEGIN
    IF pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_task_create_with_one_time_gate(uuid,uuid,bytea,text,bytea,text,jsonb,integer)'::regprocedure
    )) <> 'jas_si_agent_task_owner'
    OR pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_one_time_gate_close()'::regprocedure
    )) <> 'jas_si_agent_task_owner' THEN
        RAISE EXCEPTION 'One-time gate SECURITY DEFINER ownership is invalid';
    END IF;
    IF pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','SELECT')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','INSERT')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','UPDATE')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','DELETE')
       OR pg_catalog.has_function_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate_close()','EXECUTE') THEN
        RAISE EXCEPTION 'Runtime role has direct gate access or gate-close authority';
    END IF;
END
$block$;
