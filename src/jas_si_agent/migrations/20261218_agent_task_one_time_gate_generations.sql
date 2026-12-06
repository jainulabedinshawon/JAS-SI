-- Append-only generations for the bounded Staging Agent submission gate.
-- Preserve every existing gate row; closed generations are immutable.
-- Applying this migration does NOT open a gate and is not a Production rollout.

DO $block$
BEGIN
    IF pg_catalog.to_regclass('public.jas_si_agent_one_time_gate') IS NULL
       OR pg_catalog.to_regprocedure(
          'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)'
       ) IS NULL
       OR pg_catalog.to_regprocedure(
          'public.jas_si_agent_task_create_with_one_time_gate(uuid,uuid,bytea,text,bytea,text,jsonb,integer)'
       ) IS NULL
       OR pg_catalog.to_regprocedure('public.jas_si_agent_one_time_gate_close()') IS NULL THEN
        RAISE EXCEPTION 'The original one-time Agent gate migration must be applied first';
    END IF;
    -- The original migration creates this table as the migration executor
    -- and grants the task-owner role narrowly scoped DML privileges.
END
$block$;

-- Replace the singleton CHECK with a monotonically increasing generation ID.
-- Run table/sequence/index DDL as the existing table owner (migration executor);
-- keep the SECURITY DEFINER routine and trigger-function owner as task_owner.
ALTER TABLE public.jas_si_agent_one_time_gate
    DROP CONSTRAINT IF EXISTS jas_si_agent_one_time_gate_gate_id_check;
ALTER TABLE public.jas_si_agent_one_time_gate
    ALTER COLUMN gate_id TYPE integer;
CREATE SEQUENCE IF NOT EXISTS public.jas_si_agent_one_time_gate_gate_id_seq
    AS integer START WITH 1 INCREMENT BY 1 NO CYCLE;
ALTER SEQUENCE public.jas_si_agent_one_time_gate_gate_id_seq
    OWNED BY public.jas_si_agent_one_time_gate.gate_id;
DO $sequence$
DECLARE
    v_last bigint;
    v_called boolean;
    v_next bigint;
BEGIN
    SELECT last_value,is_called INTO v_last,v_called
      FROM public.jas_si_agent_one_time_gate_gate_id_seq;
    SELECT GREATEST(v_last,COALESCE(pg_catalog.max(gate_id)::bigint+1,1))
      INTO v_next FROM public.jas_si_agent_one_time_gate;
    PERFORM pg_catalog.setval(
        'public.jas_si_agent_one_time_gate_gate_id_seq'::regclass,
        v_next,
        CASE WHEN v_next>v_last THEN false ELSE v_called END
    );
END
$sequence$;
ALTER TABLE public.jas_si_agent_one_time_gate
    ALTER COLUMN gate_id SET DEFAULT
    pg_catalog.nextval('public.jas_si_agent_one_time_gate_gate_id_seq'::regclass);
GRANT USAGE, SELECT ON SEQUENCE public.jas_si_agent_one_time_gate_gate_id_seq
    TO jas_si_agent_task_owner;

-- Exactly one open OR consumed generation may exist at a time.
CREATE UNIQUE INDEX IF NOT EXISTS jas_si_agent_one_time_gate_one_active_generation
    ON public.jas_si_agent_one_time_gate ((1))
    WHERE state IN ('open','consumed');

-- Protect all historical rows. The only permitted changes are atomic lifecycle
-- transitions; scope and identity are immutable for every generation.
-- Keep the trigger guard owned by the migration/schema owner; it is an
-- invoker-rights trigger function and does not need SECURITY DEFINER.
CREATE OR REPLACE FUNCTION public.jas_si_agent_one_time_gate_guard_history()
RETURNS trigger
LANGUAGE plpgsql
SET search_path=pg_catalog
AS $function$
BEGIN
    IF TG_OP='TRUNCATE' THEN
        RAISE EXCEPTION 'One-time gate history is append-only'
            USING ERRCODE='55000';
    ELSIF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'One-time gate generations cannot be deleted'
            USING ERRCODE='55000';
    END IF;

    IF ROW(
        NEW.gate_id,NEW.expires_at,NEW.allowed_task_type,
        NEW.allowed_repository,NEW.allowed_commit_sha,
        NEW.allowed_api_key_id,NEW.allowed_path,NEW.created_at
    ) IS DISTINCT FROM ROW(
        OLD.gate_id,OLD.expires_at,OLD.allowed_task_type,
        OLD.allowed_repository,OLD.allowed_commit_sha,
        OLD.allowed_api_key_id,OLD.allowed_path,OLD.created_at
    ) THEN
        RAISE EXCEPTION 'One-time gate scope and identity are immutable'
            USING ERRCODE='55000';
    END IF;

    IF OLD.state='closed' THEN
        RAISE EXCEPTION 'Closed one-time gate generations are immutable'
            USING ERRCODE='55000';
    ELSIF OLD.state='open' AND NEW.state IN ('consumed','closed') THEN
        IF NEW.state='consumed'
           AND (NEW.consumed_task_id IS NULL OR NEW.consumed_at IS NULL
                OR NEW.closed_at IS NOT NULL) THEN
            RAISE EXCEPTION 'Invalid gate consumption transition'
                USING ERRCODE='55000';
        ELSIF NEW.state='closed'
           AND (NEW.closed_at IS NULL OR NEW.consumed_task_id IS NOT NULL
                OR NEW.consumed_at IS NOT NULL) THEN
            RAISE EXCEPTION 'Invalid gate close transition'
                USING ERRCODE='55000';
        END IF;
    ELSIF OLD.state='consumed' AND NEW.state='closed' THEN
        IF NEW.consumed_task_id IS DISTINCT FROM OLD.consumed_task_id
           OR NEW.consumed_at IS DISTINCT FROM OLD.consumed_at
           OR NEW.closed_at IS NULL THEN
            RAISE EXCEPTION 'Invalid consumed gate close transition'
                USING ERRCODE='55000';
        END IF;
    ELSE
        RAISE EXCEPTION 'Unsupported one-time gate state transition'
            USING ERRCODE='55000';
    END IF;
    RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_guard_history() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_one_time_gate_guard_history()
    TO jas_si_agent_task_owner, neondb_owner;

-- Table-owner DDL installs ENABLE ALWAYS guards; triggers execute the function
-- under the calling role and the task owner retains only narrow DML privileges.
DROP TRIGGER IF EXISTS jas_si_agent_one_time_gate_history_guard
    ON public.jas_si_agent_one_time_gate;
CREATE TRIGGER jas_si_agent_one_time_gate_history_guard
    BEFORE UPDATE OR DELETE ON public.jas_si_agent_one_time_gate
    FOR EACH ROW EXECUTE FUNCTION public.jas_si_agent_one_time_gate_guard_history();
ALTER TABLE public.jas_si_agent_one_time_gate
    ENABLE ALWAYS TRIGGER jas_si_agent_one_time_gate_history_guard;

DROP TRIGGER IF EXISTS jas_si_agent_one_time_gate_no_truncate
    ON public.jas_si_agent_one_time_gate;
CREATE TRIGGER jas_si_agent_one_time_gate_no_truncate
    BEFORE TRUNCATE ON public.jas_si_agent_one_time_gate
    FOR EACH STATEMENT EXECUTE FUNCTION public.jas_si_agent_one_time_gate_guard_history();
ALTER TABLE public.jas_si_agent_one_time_gate
    ENABLE ALWAYS TRIGGER jas_si_agent_one_time_gate_no_truncate;

REVOKE ALL PRIVILEGES ON TABLE public.jas_si_agent_one_time_gate
    FROM PUBLIC, jas_si_runtime, jas_si_provisioner;
GRANT SELECT, INSERT, UPDATE ON TABLE public.jas_si_agent_one_time_gate
    TO jas_si_agent_task_owner;
REVOKE DELETE ON TABLE public.jas_si_agent_one_time_gate
    FROM jas_si_agent_task_owner;

-- Match the original migration's narrowly scoped temporary CREATE grant.
-- It is revoked again after all SECURITY DEFINER routines are replaced.
GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
-- Opening is serialized, rejects a second active generation, and always
-- allocates a new sequence-backed ID. No old generation is reused or rewritten.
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
       OR p_commit_sha IS NULL OR p_commit_sha !~ '^[0-9a-f]{40}$'
       OR p_path IS NULL OR pg_catalog.length(p_path) NOT BETWEEN 1 AND 500
       OR pg_catalog.left(p_path,1)='/'
       OR pg_catalog.strpos(p_path,pg_catalog.chr(92))>0
       OR p_path ~ '(^|/)\.\.?(/|$)'
       OR p_ttl_minutes IS NULL OR p_ttl_minutes NOT BETWEEN 1 AND 60 THEN
        RAISE EXCEPTION 'Invalid one-time Staging gate scope'
            USING ERRCODE='22023';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(72193, 1);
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
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_guard_history() FROM PUBLIC;

-- Recreate the two routines explicitly. This avoids textual rewriting of
-- multiple predicates and binds every transition to the locked generation ID.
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
     WHERE state IN ('open','consumed')
     ORDER BY gate_id DESC
     LIMIT 1
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'One-time Staging task gate is not open'
            USING ERRCODE='55000';
    END IF;
    IF (v_gate.state='open' AND v_gate.expires_at <= pg_catalog.clock_timestamp()) THEN
        RAISE EXCEPTION 'One-time Staging task gate is expired'
            USING ERRCODE='55000';
    END IF;

    IF p_api_key_id IS DISTINCT FROM v_gate.allowed_api_key_id
       OR p_task_type IS DISTINCT FROM v_gate.allowed_task_type
       OR p_input_payload IS NULL
       OR pg_catalog.jsonb_typeof(p_input_payload) <> 'object'
       OR p_input_payload->>'repository' IS DISTINCT FROM v_gate.allowed_repository
       OR p_input_payload->>'commit_sha' IS DISTINCT FROM v_gate.allowed_commit_sha
       OR p_input_payload->'paths' IS DISTINCT FROM pg_catalog.jsonb_build_array(v_gate.allowed_path)
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.jsonb_object_keys(p_input_payload)) <> 3 THEN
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
               consumed_at=pg_catalog.clock_timestamp()
         WHERE gate_id=v_gate.gate_id AND state='open';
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
DECLARE
    v_gate_id integer;
    v_state text;
BEGIN
    SELECT gate_id,state INTO v_gate_id,v_state
      FROM public.jas_si_agent_one_time_gate
     ORDER BY gate_id DESC
     LIMIT 1
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF v_state='closed' THEN
        RETURN true;
    END IF;
    UPDATE public.jas_si_agent_one_time_gate
       SET state='closed',closed_at=pg_catalog.clock_timestamp()
     WHERE gate_id=v_gate_id AND state IN ('open','consumed');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'One-time gate generation changed during close'
            USING ERRCODE='40001';
    END IF;
    RETURN true;
END;
$function$;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    uuid,uuid,bytea,text,bytea,text,jsonb,integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_close() FROM PUBLIC;
REVOKE DELETE ON TABLE public.jas_si_agent_one_time_gate FROM jas_si_agent_task_owner;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $block$
BEGIN
    IF pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)'::regprocedure
    )) <> 'jas_si_agent_task_owner'
    OR pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_task_create_with_one_time_gate(uuid,uuid,bytea,text,bytea,text,jsonb,integer)'::regprocedure
    )) <> 'jas_si_agent_task_owner'
    OR pg_catalog.pg_get_userbyid((
        SELECT p.proowner FROM pg_catalog.pg_proc p
         WHERE p.oid='public.jas_si_agent_one_time_gate_close()'::regprocedure
    )) <> 'jas_si_agent_task_owner' THEN
        RAISE EXCEPTION 'One-time gate SECURITY DEFINER ownership changed';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger
         WHERE tgrelid='public.jas_si_agent_one_time_gate'::regclass
           AND tgname='jas_si_agent_one_time_gate_history_guard'
           AND tgenabled='A'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger
         WHERE tgrelid='public.jas_si_agent_one_time_gate'::regclass
           AND tgname='jas_si_agent_one_time_gate_no_truncate'
           AND tgenabled='A'
    ) THEN
        RAISE EXCEPTION 'One-time gate append-only triggers are not ENABLE ALWAYS';
    END IF;
    IF pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','SELECT')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','INSERT')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','UPDATE')
       OR pg_catalog.has_table_privilege('jas_si_runtime',
          'public.jas_si_agent_one_time_gate','DELETE')
       OR pg_catalog.has_table_privilege('jas_si_provisioner',
          'public.jas_si_agent_one_time_gate','SELECT')
       OR pg_catalog.has_table_privilege('jas_si_provisioner',
          'public.jas_si_agent_one_time_gate','INSERT')
       OR pg_catalog.has_table_privilege('jas_si_provisioner',
          'public.jas_si_agent_one_time_gate','UPDATE')
       OR pg_catalog.has_table_privilege('jas_si_provisioner',
          'public.jas_si_agent_one_time_gate','DELETE') THEN
        RAISE EXCEPTION 'Runtime/provisioner regained direct gate table access';
    END IF;
END
$block$;
