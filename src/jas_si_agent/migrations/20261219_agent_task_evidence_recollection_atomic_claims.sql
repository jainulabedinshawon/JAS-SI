-- Bind evidence recollection to the ordinary verifier task claim.
-- The same token fences the request and task rows. The task-principal trigger
-- binds the task claim to session_user (the dedicated verifier LOGIN); the
-- mTLS certificate registry must pin its verifier principal_id to that exact
-- login name. No request-supplied identity is trusted.

GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_agent_evidence_request_claim(
    p_limit integer DEFAULT 10,
    p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    request_id uuid,task_id uuid,tenant_id uuid,task_type text,
    input_payload jsonb,result_payload jsonb,claim_token uuid
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
    v_expired record;
    v_candidate record;
    v_token uuid;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 20
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RAISE EXCEPTION 'Invalid evidence request claim bounds' USING ERRCODE='22023';
    END IF;

    -- Close exhausted request/task pairs together. Expired claim cleanup is
    -- allowed by the task-principal trigger; active claims are never stolen.
    FOR v_expired IN
        SELECT r.request_id,r.task_id,r.tenant_id,r.claim_token
          FROM public.jas_si_agent_evidence_requests r
          JOIN public.jas_si_agent_tasks q
            ON q.task_id=r.task_id AND q.tenant_id=r.tenant_id
         WHERE r.status='claimed' AND r.attempt_count>=3
           AND r.lease_expires_at<=v_now
           AND q.status='awaiting_verification'
           AND q.verifier_claim_token=r.claim_token
           AND q.verifier_lease_expires_at<=v_now
         ORDER BY r.requested_at,r.request_id
         LIMIT 20
         FOR UPDATE OF r,q SKIP LOCKED
    LOOP
        UPDATE public.jas_si_agent_tasks AS q
           SET status='human_review_required',
               verifier_claim_token=NULL,verifier_claimed_at=NULL,
               verifier_lease_expires_at=NULL,updated_at=v_now
         WHERE q.task_id=v_expired.task_id AND q.tenant_id=v_expired.tenant_id
           AND q.status='awaiting_verification'
           AND q.verifier_claim_token=v_expired.claim_token
           AND q.verifier_lease_expires_at<=v_now;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Expired evidence task cleanup lost its claim fence';
        END IF;
        UPDATE public.jas_si_agent_evidence_requests AS r
           SET status='inconclusive',claim_token=NULL,claimed_at=NULL,
               lease_expires_at=NULL,next_attempt_at=NULL,
               last_reason_code='EVIDENCE_REQUEST_RETRY_EXHAUSTED'
         WHERE r.request_id=v_expired.request_id
           AND r.status='claimed' AND r.claim_token=v_expired.claim_token;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Expired evidence request cleanup lost its claim fence';
        END IF;
    END LOOP;

    -- Lock both rows before assigning one shared token. A reclaimed request
    -- must still own the matching expired task token.
    FOR v_candidate IN
        SELECT r.request_id,r.task_id,r.tenant_id,r.claim_token AS old_claim_token,
               q.task_type::text AS task_type,q.input_payload,q.result_payload
          FROM public.jas_si_agent_evidence_requests r
          JOIN public.jas_si_agent_tasks q
            ON q.task_id=r.task_id AND q.tenant_id=r.tenant_id
          JOIN public.jas_si_agent_task_review_events e
            ON e.decision_event_id=r.review_event_id
           AND e.task_id=r.task_id AND e.tenant_id=r.tenant_id
         WHERE r.status IN ('pending','claimed')
           AND r.attempt_count<3
           AND r.next_attempt_at<=v_now
           AND (
             (r.status='pending' AND q.status='human_review_required'
              AND q.verifier_claim_token IS NULL)
             OR
             (r.status='claimed' AND r.lease_expires_at<=v_now
              AND q.status='awaiting_verification'
              AND q.verifier_claim_token=r.claim_token
              AND q.verifier_lease_expires_at<=v_now)
           )
           AND q.task_type='github.read_repository'
           AND q.input_payload IS NOT NULL AND q.result_payload IS NOT NULL
           AND e.decision='request_more_evidence'
         ORDER BY r.next_attempt_at,r.requested_at,r.request_id
         LIMIT p_limit
         FOR UPDATE OF r,q SKIP LOCKED
    LOOP
        v_token := pg_catalog.gen_random_uuid();

        UPDATE public.jas_si_agent_evidence_requests AS r
           SET status='claimed',claim_token=v_token,claimed_at=v_now,
               lease_expires_at=v_now+pg_catalog.make_interval(secs=>p_lease_seconds),
               attempt_count=attempt_count+1
         WHERE r.request_id=v_candidate.request_id
           AND (
             (r.status='pending' AND r.claim_token IS NULL)
             OR (r.status='claimed' AND r.claim_token=v_candidate.old_claim_token
                 AND r.lease_expires_at<=v_now)
           );
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Evidence request claim lost its row lock';
        END IF;

        UPDATE public.jas_si_agent_tasks AS q
           SET status='awaiting_verification',
               verifier_claim_token=v_token,verifier_claimed_at=v_now,
               verifier_lease_expires_at=v_now+pg_catalog.make_interval(secs=>p_lease_seconds),
               verifier_attempt_count=q.verifier_attempt_count+1,updated_at=v_now
         WHERE q.task_id=v_candidate.task_id AND q.tenant_id=v_candidate.tenant_id
           AND (
             (q.status='human_review_required' AND q.verifier_claim_token IS NULL)
             OR
             (q.status='awaiting_verification'
              AND q.verifier_claim_token=v_candidate.old_claim_token
              AND q.verifier_lease_expires_at<=v_now)
           );
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Evidence request/task claim could not be committed atomically';
        END IF;

        RETURN QUERY
        SELECT v_candidate.request_id,v_candidate.task_id,v_candidate.tenant_id,
               v_candidate.task_type,v_candidate.input_payload,
               v_candidate.result_payload,v_token;
    END LOOP;
END;
$function$;

CREATE OR REPLACE FUNCTION public.jas_si_agent_evidence_request_record_inconclusive(
    p_request_id uuid,p_task_id uuid,p_tenant_id uuid,
    p_claim_token uuid,p_reason_code text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
    v_attempt integer;
    v_status text;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_request_id IS NULL OR p_task_id IS NULL OR p_tenant_id IS NULL
       OR p_claim_token IS NULL OR p_reason_code IS NULL
       OR p_reason_code !~ '^[A-Z0-9_]{1,64}$' THEN
        RAISE EXCEPTION 'Invalid evidence request outcome' USING ERRCODE='22023';
    END IF;

    SELECT r.attempt_count INTO v_attempt
      FROM public.jas_si_agent_evidence_requests r
      JOIN public.jas_si_agent_tasks q
        ON q.task_id=r.task_id AND q.tenant_id=r.tenant_id
     WHERE r.request_id=p_request_id AND r.task_id=p_task_id
       AND r.tenant_id=p_tenant_id AND r.status='claimed'
       AND r.claim_token=p_claim_token AND r.lease_expires_at>v_now
       AND q.status='awaiting_verification'
       AND q.verifier_claim_token=p_claim_token
       AND q.verifier_claim_owner=session_user::name
       AND q.verifier_lease_expires_at>v_now
     FOR UPDATE OF r,q;
    IF NOT FOUND THEN RETURN NULL; END IF;

    UPDATE public.jas_si_agent_tasks
       SET status='human_review_required',
           verifier_claim_token=NULL,verifier_claimed_at=NULL,
           verifier_lease_expires_at=NULL,updated_at=v_now
     WHERE task_id=p_task_id AND tenant_id=p_tenant_id
       AND status='awaiting_verification'
       AND verifier_claim_token=p_claim_token
       AND verifier_claim_owner=session_user::name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Evidence task release lost its claim fence';
    END IF;

    IF v_attempt>=3 THEN
        v_status := 'inconclusive';
        UPDATE public.jas_si_agent_evidence_requests
           SET status=v_status,last_reason_code=p_reason_code,
               claim_token=NULL,claimed_at=NULL,lease_expires_at=NULL,
               next_attempt_at=NULL
         WHERE request_id=p_request_id AND claim_token=p_claim_token;
    ELSE
        v_status := 'pending';
        UPDATE public.jas_si_agent_evidence_requests
           SET status=v_status,last_reason_code=p_reason_code,
               claim_token=NULL,claimed_at=NULL,lease_expires_at=NULL,
               next_attempt_at=v_now+pg_catalog.make_interval(
                   secs=>LEAST(300,15*(2^GREATEST(v_attempt-1,0))::integer)
               )
         WHERE request_id=p_request_id AND claim_token=p_claim_token;
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Evidence request release lost its claim fence';
    END IF;
    RETURN v_status;
END;
$function$;

CREATE OR REPLACE FUNCTION public.jas_si_agent_evidence_request_finalize_success(
    p_request_id uuid,p_task_id uuid,p_tenant_id uuid,p_claim_token uuid,
    p_evidence_id uuid,p_collector_id text,p_evidence_digest bytea,
    p_evidence_payload jsonb,p_collected_at timestamptz
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
    v_success boolean;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_request_id IS NULL OR p_task_id IS NULL OR p_tenant_id IS NULL
       OR p_claim_token IS NULL THEN
        RAISE EXCEPTION 'Invalid evidence request finalization fence' USING ERRCODE='22023';
    END IF;

    PERFORM 1
      FROM public.jas_si_agent_evidence_requests r
      JOIN public.jas_si_agent_tasks q
        ON q.task_id=r.task_id AND q.tenant_id=r.tenant_id
     WHERE r.request_id=p_request_id AND r.task_id=p_task_id
       AND r.tenant_id=p_tenant_id AND r.status='claimed'
       AND r.claim_token=p_claim_token AND r.lease_expires_at>v_now
       AND q.status='awaiting_verification'
       AND q.task_type='github.read_repository'
       AND q.verifier_claim_token=p_claim_token
       AND q.verifier_claim_owner=session_user::name
       AND q.verifier_lease_expires_at>v_now
     FOR UPDATE OF r,q;
    IF NOT FOUND THEN RETURN false; END IF;

    -- The ordinary finalizer validates and consumes this exact task claim.
    -- It is no longer given a request token masquerading as a task claim.
    SELECT public.jas_si_agent_task_finalize_success(
        p_evidence_id,p_task_id,p_tenant_id,p_claim_token,p_collector_id,
        p_evidence_digest,p_evidence_payload,p_collected_at
    ) INTO v_success;

    IF v_success IS NOT TRUE THEN
        RETURN false;
    END IF;

    UPDATE public.jas_si_agent_evidence_requests
       SET status='completed',completed_at=v_now,last_reason_code=NULL,
           claim_token=NULL,claimed_at=NULL,lease_expires_at=NULL,
           next_attempt_at=NULL
     WHERE request_id=p_request_id AND task_id=p_task_id
       AND tenant_id=p_tenant_id AND status='claimed'
       AND claim_token=p_claim_token;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Evidence request completion lost its claim fence';
    END IF;
    RETURN true;
END;
$function$;

-- Ordinary verifier polling must never race an evidence-only request.
CREATE OR REPLACE FUNCTION public.jas_si_agent_task_verification_claim(
    p_limit integer DEFAULT 10,p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    task_id uuid,tenant_id uuid,task_type text,input_payload jsonb,
    result_payload jsonb,reported_at timestamptz,verifier_claim_token uuid
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 20
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RAISE EXCEPTION 'Invalid verifier claim bounds' USING ERRCODE='22023';
    END IF;
    RETURN QUERY
    WITH candidates AS (
        SELECT q.task_id
          FROM public.jas_si_agent_tasks q
         WHERE q.status='awaiting_verification'
           AND q.task_type='github.read_repository'
           AND q.result_payload IS NOT NULL AND q.reported_at IS NOT NULL
           AND (q.verifier_claim_token IS NULL
                OR q.verifier_lease_expires_at<=pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_agent_evidence_requests r
                WHERE r.task_id=q.task_id AND r.tenant_id=q.tenant_id
                  AND r.status IN ('pending','claimed')
           )
         ORDER BY q.reported_at,q.task_id
         LIMIT p_limit FOR UPDATE OF q SKIP LOCKED
    )
    UPDATE public.jas_si_agent_tasks q
       SET verifier_claim_token=pg_catalog.gen_random_uuid(),
           verifier_claimed_at=pg_catalog.clock_timestamp(),
           verifier_lease_expires_at=pg_catalog.clock_timestamp()
               +pg_catalog.make_interval(secs=>p_lease_seconds),
           verifier_attempt_count=q.verifier_attempt_count+1,
           updated_at=pg_catalog.clock_timestamp()
      FROM candidates c
     WHERE q.task_id=c.task_id
    RETURNING q.task_id,q.tenant_id,q.task_type::text,q.input_payload,
              q.result_payload,q.reported_at,q.verifier_claim_token;
END;
$function$;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid; v_owner text;
BEGIN
    FOREACH v_proc IN ARRAY ARRAY[
        'public.jas_si_agent_evidence_request_claim(integer,integer)'::regprocedure::oid,
        'public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text)'::regprocedure::oid,
        'public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)'::regprocedure::oid,
        'public.jas_si_agent_task_verification_claim(integer,integer)'::regprocedure::oid
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO v_owner
          FROM pg_catalog.pg_proc p WHERE p.oid=v_proc;
        IF v_owner<>'jas_si_agent_task_owner'
           OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
           OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[])
                      @> ARRAY['search_path=pg_catalog']::text[]
                     FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
           OR NOT pg_catalog.has_function_privilege('jas_si_agent_verifier',v_proc,'EXECUTE')
           OR pg_catalog.has_function_privilege('jas_si_agent_worker',v_proc,'EXECUTE')
           OR EXISTS (
               SELECT 1 FROM pg_catalog.aclexplode(
                   COALESCE((SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
                            pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)))
               ) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
           ) THEN
            RAISE EXCEPTION 'Evidence recollection atomic claim security boundary invalid';
        END IF;
    END LOOP;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger t
         WHERE t.tgrelid='public.jas_si_agent_tasks'::regclass
           AND t.tgname='jas_si_agent_task_db_principal_guard'
           AND t.tgenabled='O'
    ) THEN
        RAISE EXCEPTION 'Task database-principal guard is not enabled';
    END IF;
END
$assert$;
