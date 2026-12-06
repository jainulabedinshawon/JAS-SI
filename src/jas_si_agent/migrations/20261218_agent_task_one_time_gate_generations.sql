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
    IF pg_catalog.pg_get_userbyid((
        SELECT c.relowner FROM pg_catalog.pg_class c
         WHERE c.oid='public.jas_si_agent_one_time_gate'::regclass
    )) <> 'jas_si_agent_task_owner' THEN
        RAISE EXCEPTION 'Unexpected one-time gate table owner';
    END IF;
END
$block$;

-- Replace the singleton CHECK with a monotonically increasing generation ID.
ALTER TABLE public.jas_si_agent_one_time_gate
    DROP CONSTRAINT IF EXISTS jas_si_agent_one_time_gate_gate_id_check;
ALTER TABLE public.jas_si_agent_one_time_gate
    ALTER COLUMN gate_id TYPE integer;

SET LOCAL ROLE jas_si_agent_task_owner;
CREATE SEQUENCE IF NOT EXISTS public.jas_si_agent_one_time_gate_gate_id_seq
    AS integer START WITH 1 INCREMENT BY 1 NO CYCLE;
ALTER SEQUENCE public.jas_si_agent_one_time_gate_gate_id_seq
    OWNED BY public.jas_si_agent_one_time_gate.gate_id;
SELECT pg_catalog.setval(
    'public.jas_si_agent_one_time_gate_gate_id_seq'::regclass,
    COALESCE((SELECT pg_catalog.max(gate_id) + 1
                FROM public.jas_si_agent_one_time_gate),1),
    false
);
ALTER TABLE public.jas_si_agent_one_time_gate
    ALTER COLUMN gate_id SET DEFAULT
    pg_catalog.nextval('public.jas_si_agent_one_time_gate_gate_id_seq'::regclass);
GRANT USAGE, SELECT ON SEQUENCE public.jas_si_agent_one_time_gate_gate_id_seq
    TO jas_si_agent_task_owner;
RESET ROLE;

-- Exactly one open OR consumed generation may exist at a time. A consumed gate
-- must be explicitly closed before another generation can be opened.
CREATE UNIQUE INDEX IF NOT EXISTS jas_si_agent_one_time_gate_one_active_generation
    ON public.jas_si_agent_one_time_gate ((1))
    WHERE state IN ('open','consumed');

-- Protect all historical rows. The only permitted changes are the atomic
-- open -> consumed/closed and consumed -> closed lifecycle transitions.
SET LOCAL ROLE jas_si_agent_task_owner;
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
RESET ROLE;

REVOKE ALL PRIVILEGES ON TABLE public.jas_si_agent_one_time_gate
    FROM PUBLIC, jas_si_runtime, jas_si_provisioner;
GRANT SELECT, INSERT, UPDATE ON TABLE public.jas_si_agent_one_time_gate
    TO jas_si_agent_task_owner;
REVOKE DELETE ON TABLE public.jas_si_agent_one_time_gate
    FROM jas_si_agent_task_owner;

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
RESET ROLE;

-- Keep the established task-creation routine and its security contract, while
-- resolving the current active generation rather than the historical ID 1.
DO $block$
DECLARE
    v_definition text;
    v_old text := 'WHERE gate_id=1';
    v_new text := 'WHERE state IN (''open'',''consumed'') ORDER BY gate_id DESC LIMIT 1';
    v_signature regprocedure :=
      'public.jas_si_agent_task_create_with_one_time_gate(uuid,uuid,bytea,text,bytea,text,jsonb,integer)'::regprocedure;
BEGIN
    v_definition := pg_catalog.pg_get_functiondef(v_signature);
    IF pg_catalog.strpos(v_definition,v_old)>0 THEN
        v_definition := pg_catalog.replace(v_definition,v_old,v_new);
    ELSIF pg_catalog.strpos(v_definition,v_new)=0 THEN
        RAISE EXCEPTION 'Unexpected gated task creation function definition';
    END IF;
    EXECUTE v_definition;
END
$block$;

-- Close only the currently active generation. A closed historical row is never
-- selected or modified by a later close request.
DO $block$
DECLARE
    v_definition text;
    v_old text := 'WHERE gate_id=1';
    v_new text := 'WHERE state IN (''open'',''consumed'') ORDER BY gate_id DESC LIMIT 1';
    v_signature regprocedure :=
      'public.jas_si_agent_one_time_gate_close()'::regprocedure;
BEGIN
    v_definition := pg_catalog.pg_get_functiondef(v_signature);
    IF pg_catalog.strpos(v_definition,v_old)>0 THEN
        v_definition := pg_catalog.replace(v_definition,v_old,v_new);
    ELSIF pg_catalog.strpos(v_definition,v_new)=0 THEN
        RAISE EXCEPTION 'Unexpected one-time gate close function definition';
    END IF;
    EXECUTE v_definition;
END
$block$;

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
       OR pg_catalog.has_table_privilege('jas_si_si_provisioner',
          'public.jas_si_agent_one_time_gate','DELETE') THEN
        RAISE EXCEPTION 'Runtime/provisioner regained direct gate table access';
    END IF;
END
$block$;

-- Preserve the original grants: runtime may call only the gated task creator;
-- it cannot administer or inspect the gate itself.
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_one_time_gate_close()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_create_with_one_time_gate(
    uuid,uuid,bytea,text,bytea,text,jsonb,integer
) FROM PUBLIC;
