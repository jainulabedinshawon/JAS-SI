-- Add exact-task claim routines for the one-time Staging lifecycle.
-- These overloads never poll or clean up unrelated queue rows. Existing batch
-- routines remain available to long-running supervisors.
-- The ordinary verifier batch routine is also restored to bounded retry and
-- backoff semantics; evidence-request tasks remain excluded from that queue.

GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_agent_task_claim_targeted(
    p_worker_id uuid,p_task_id uuid,p_lease_seconds integer DEFAULT 60
) RETURNS TABLE(
    task_id uuid,tenant_id uuid,task_type text,input_payload jsonb,attempt_count integer,
    max_attempts integer,lease_fence bigint,lease_expires_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_worker','MEMBER') THEN
        RAISE EXCEPTION 'Worker identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_worker_id IS NULL OR p_task_id IS NULL
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 15 AND 300 THEN
        RAISE EXCEPTION 'Invalid targeted worker claim request' USING ERRCODE='22023';
    END IF;

    -- Intentionally claim only a new/queued exact task. An expired running
    -- lease is not globally cleaned up here; the ordinary queue routine owns
    -- general recovery. No unrelated task can be touched by this function.
    RETURN QUERY
    WITH candidate AS (
        SELECT q.task_id
          FROM public.jas_si_agent_tasks q
         WHERE q.task_id=p_task_id
           AND q.status='queued'
           AND q.task_type='github.read_repository'
           AND q.next_attempt_at<=v_now
           AND q.attempt_count<q.max_attempts
         FOR UPDATE SKIP LOCKED
    )
    UPDATE public.jas_si_agent_tasks q
       SET status='running',
           attempt_count=q.attempt_count+1,
           lease_owner=p_worker_id::text,
           lease_expires_at=v_now+pg_catalog.make_interval(secs=>p_lease_seconds),
           lease_fence=q.lease_fence+1,
           updated_at=v_now,
           error_code=NULL
      FROM candidate c
     WHERE q.task_id=c.task_id
    RETURNING q.task_id,q.tenant_id,q.task_type::text,q.input_payload,q.attempt_count,
              q.max_attempts,q.lease_fence,q.lease_expires_at;
END;
$function$;

-- Restore verifier retry ceiling/backoff to the batch routine while retaining
-- the evidence-request exclusion introduced by the evidence recollection work.
CREATE OR REPLACE FUNCTION public.jas_si_agent_task_verification_claim(
    p_limit integer DEFAULT 10,p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    task_id uuid,tenant_id uuid,task_type text,input_payload jsonb,
    result_payload jsonb,reported_at timestamptz,verifier_claim_token uuid
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 20
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RAISE EXCEPTION 'Invalid verifier claim bounds' USING ERRCODE='22023';
    END IF;

    UPDATE public.jas_si_agent_tasks q
       SET status='human_review_required',
           verifier_claim_token=NULL,verifier_claimed_at=NULL,
           verifier_lease_expires_at=NULL,verifier_next_attempt_at=NULL,
           verifier_last_status='INCONCLUSIVE',
           verifier_last_reason='VERIFIER_LEASE_EXPIRED_AFTER_RETRY_LIMIT',
           error_code='VERIFICATION_RETRY_EXHAUSTED',updated_at=v_now
     WHERE q.status='awaiting_verification'
       AND q.verifier_attempt_count>=3
       AND q.verifier_claim_token IS NOT NULL
       AND q.verifier_lease_expires_at<=v_now;

    RETURN QUERY
    WITH candidates AS (
        SELECT q.task_id
          FROM public.jas_si_agent_tasks q
         WHERE q.status='awaiting_verification'
           AND q.task_type='github.read_repository'
           AND q.result_payload IS NOT NULL AND q.reported_at IS NOT NULL
           AND q.verifier_attempt_count<3
           AND q.verifier_next_attempt_at<=v_now
           AND (q.verifier_claim_token IS NULL OR q.verifier_lease_expires_at<=v_now)
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_agent_evidence_requests r
                WHERE r.task_id=q.task_id AND r.tenant_id=q.tenant_id
                  AND r.status IN ('pending','claimed')
           )
         ORDER BY q.verifier_next_attempt_at,q.reported_at,q.task_id
         LIMIT p_limit FOR UPDATE OF q SKIP LOCKED
    )
    UPDATE public.jas_si_agent_tasks q
       SET verifier_claim_token=pg_catalog.gen_random_uuid(),
           verifier_claimed_at=v_now,
           verifier_lease_expires_at=v_now+pg_catalog.make_interval(secs=>p_lease_seconds),
           verifier_attempt_count=q.verifier_attempt_count+1,
           updated_at=v_now
      FROM candidates c
     WHERE q.task_id=c.task_id
    RETURNING q.task_id,q.tenant_id,q.task_type::text,q.input_payload,
              q.result_payload,q.reported_at,q.verifier_claim_token;
END;
$function$;

CREATE OR REPLACE FUNCTION public.jas_si_agent_task_verification_claim_targeted(
    p_task_id uuid,p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    task_id uuid,tenant_id uuid,task_type text,input_payload jsonb,
    result_payload jsonb,reported_at timestamptz,verifier_claim_token uuid
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_task_id IS NULL OR p_lease_seconds IS NULL
       OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RAISE EXCEPTION 'Invalid targeted verifier claim bounds' USING ERRCODE='22023';
    END IF;

    -- Exhaustion cleanup is exact-task scoped and never scans other tenants.
    UPDATE public.jas_si_agent_tasks q
       SET status='human_review_required',
           verifier_claim_token=NULL,verifier_claimed_at=NULL,
           verifier_lease_expires_at=NULL,verifier_next_attempt_at=NULL,
           verifier_last_status='INCONCLUSIVE',
           verifier_last_reason='VERIFIER_LEASE_EXPIRED_AFTER_RETRY_LIMIT',
           error_code='VERIFICATION_RETRY_EXHAUSTED',updated_at=v_now
     WHERE q.task_id=p_task_id AND q.status='awaiting_verification'
       AND q.verifier_attempt_count>=3
       AND q.verifier_claim_token IS NOT NULL
       AND q.verifier_lease_expires_at<=v_now;

    RETURN QUERY
    WITH candidate AS (
        SELECT q.task_id
          FROM public.jas_si_agent_tasks q
         WHERE q.task_id=p_task_id
           AND q.status='awaiting_verification'
           AND q.task_type='github.read_repository'
           AND q.result_payload IS NOT NULL AND q.reported_at IS NOT NULL
           AND q.verifier_attempt_count<3
           AND q.verifier_next_attempt_at<=v_now
           AND (q.verifier_claim_token IS NULL OR q.verifier_lease_expires_at<=v_now)
           AND NOT EXISTS (
               SELECT 1 FROM public.jas_si_agent_evidence_requests r
                WHERE r.task_id=q.task_id AND r.tenant_id=q.tenant_id
                  AND r.status IN ('pending','claimed')
           )
         FOR UPDATE OF q SKIP LOCKED
    )
    UPDATE public.jas_si_agent_tasks q
       SET verifier_claim_token=pg_catalog.gen_random_uuid(),
           verifier_claimed_at=v_now,
           verifier_lease_expires_at=v_now+pg_catalog.make_interval(secs=>p_lease_seconds),
           verifier_attempt_count=q.verifier_attempt_count+1,updated_at=v_now
      FROM candidate c
     WHERE q.task_id=c.task_id
    RETURNING q.task_id,q.tenant_id,q.task_type::text,q.input_payload,
              q.result_payload,q.reported_at,q.verifier_claim_token;
END;
$function$;

CREATE OR REPLACE FUNCTION public.jas_si_agent_evidence_request_claim_targeted(
    p_task_id uuid,p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    request_id uuid,task_id uuid,tenant_id uuid,task_type text,
    input_payload jsonb,result_payload jsonb,claim_token uuid
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
    v_expired record;
    v_candidate record;
    v_token uuid;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_task_id IS NULL OR p_lease_seconds IS NULL
       OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RAISE EXCEPTION 'Invalid targeted evidence claim bounds' USING ERRCODE='22023';
    END IF;

    -- Exhausted cleanup is restricted to the requested task.
    FOR v_expired IN
        SELECT r.request_id,r.task_id,r.tenant_id,r.claim_token
          FROM public.jas_si_agent_evidence_requests r
          JOIN public.jas_si_agent_tasks q
            ON q.task_id=r.task_id AND q.tenant_id=r.tenant_id
         WHERE r.task_id=p_task_id AND r.status='claimed'
           AND r.attempt_count>=3 AND r.lease_expires_at<=v_now
           AND q.status='awaiting_verification'
           AND q.verifier_claim_token=r.claim_token
           AND q.verifier_lease_expires_at<=v_now
         FOR UPDATE OF r,q SKIP LOCKED
    LOOP
        UPDATE public.jas_si_agent_tasks q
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
        UPDATE public.jas_si_agent_evidence_requests r
           SET status='inconclusive',claim_token=NULL,claimed_at=NULL,
               lease_expires_at=NULL,next_attempt_at=NULL,
               last_reason_code='EVIDENCE_REQUEST_RETRY_EXHAUSTED'
         WHERE r.request_id=v_expired.request_id
           AND r.status='claimed' AND r.claim_token=v_expired.claim_token;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Expired evidence request cleanup lost its claim fence';
        END IF;
    END LOOP;

    FOR v_candidate IN
        SELECT r.request_id,r.task_id,r.tenant_id,r.claim_token AS old_claim_token,
               q.task_type::text AS task_type,q.input_payload,q.result_payload
          FROM public.jas_si_agent_evidence_requests r
          JOIN public.jas_si_agent_tasks q
            ON q.task_id=r.task_id AND q.tenant_id=r.tenant_id
          JOIN public.jas_si_agent_task_review_events e
            ON e.decision_event_id=r.review_event_id
           AND e.task_id=r.task_id AND e.tenant_id=r.tenant_id
         WHERE r.task_id=p_task_id AND r.status IN ('pending','claimed')
           AND r.attempt_count<3 AND r.next_attempt_at<=v_now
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
         LIMIT 1 FOR UPDATE OF r,q SKIP LOCKED
    LOOP
        v_token := pg_catalog.gen_random_uuid();

        UPDATE public.jas_si_agent_evidence_requests r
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

        UPDATE public.jas_si_agent_tasks q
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

-- Function ACL changes must be performed while acting as the function
-- owner. A migration login that owns the schema is not necessarily allowed
-- to revoke another role's default PUBLIC EXECUTE grant after RESET ROLE.
REVOKE ALL ON FUNCTION public.jas_si_agent_task_claim_targeted(uuid,uuid,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_verification_claim(integer,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_verification_claim_targeted(uuid,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_verification_release(uuid,uuid,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_evidence_request_claim(integer,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_evidence_request_claim_targeted(uuid,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_claim_targeted(uuid,uuid,integer) TO jas_si_agent_worker;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_verification_claim(integer,integer) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_verification_claim_targeted(uuid,integer) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_verification_release(uuid,uuid,uuid) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_evidence_request_claim(integer,integer) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_evidence_request_claim_targeted(uuid,integer) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text) TO jas_si_agent_verifier;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) TO jas_si_agent_verifier;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid; v_owner text; v_role text; v_table text; v_privilege text;
BEGIN
    FOREACH v_proc IN ARRAY ARRAY[
        'public.jas_si_agent_task_claim_targeted(uuid,uuid,integer)'::regprocedure::oid,
        'public.jas_si_agent_task_verification_claim(integer,integer)'::regprocedure::oid,
        'public.jas_si_agent_task_verification_claim_targeted(uuid,integer)'::regprocedure::oid,
        'public.jas_si_agent_evidence_request_claim_targeted(uuid,integer)'::regprocedure::oid
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO v_owner
          FROM pg_catalog.pg_proc p WHERE p.oid=v_proc;
        IF v_owner<>'jas_si_agent_task_owner'
           OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
           OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[])
                      @> ARRAY['search_path=pg_catalog']::text[]
                     FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
           OR EXISTS (
               SELECT 1 FROM pg_catalog.aclexplode(
                   COALESCE((SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
                            pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)))
               ) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
           ) THEN
            RAISE EXCEPTION 'Targeted task claim routine security boundary invalid';
        END IF;
    END LOOP;

    -- Assert least-privilege EXECUTE grants explicitly: the worker may invoke
    -- only its targeted claim routine; verifier routines belong only to the
    -- verifier principal. SECURITY DEFINER does not replace this caller ACL.
    IF NOT pg_catalog.has_function_privilege(
           'jas_si_agent_worker',
           'public.jas_si_agent_task_claim_targeted(uuid,uuid,integer)'::regprocedure,
           'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
           'jas_si_agent_verifier',
           'public.jas_si_agent_task_claim_targeted(uuid,uuid,integer)'::regprocedure,
           'EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
           'jas_si_agent_verifier',
           'public.jas_si_agent_task_verification_claim(integer,integer)'::regprocedure,
           'EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
           'jas_si_agent_verifier',
           'public.jas_si_agent_task_verification_claim_targeted(uuid,integer)'::regprocedure,
           'EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
           'jas_si_agent_verifier',
           'public.jas_si_agent_evidence_request_claim_targeted(uuid,integer)'::regprocedure,
           'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
           'jas_si_agent_worker',
           'public.jas_si_agent_task_verification_claim(integer,integer)'::regprocedure,
           'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
           'jas_si_agent_worker',
           'public.jas_si_agent_task_verification_claim_targeted(uuid,integer)'::regprocedure,
           'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
           'jas_si_agent_worker',
           'public.jas_si_agent_evidence_request_claim_targeted(uuid,integer)'::regprocedure,
           'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'Targeted task claim role-specific EXECUTE grants are invalid';
    END IF;

    -- Capability roles must not bypass SECURITY DEFINER routines through
    -- direct privileges on any task/evidence/review table. Check every
    -- table-level privilege, not only SELECT and UPDATE on the task table.
    FOREACH v_role IN ARRAY ARRAY['jas_si_agent_worker','jas_si_agent_verifier'] LOOP
        FOREACH v_table IN ARRAY ARRAY[
            'jas_si_agent_tasks',
            'jas_si_agent_evidence_records',
            'jas_si_agent_evidence_requests',
            'jas_si_agent_task_review_events'
        ] LOOP
            FOREACH v_privilege IN ARRAY ARRAY[
                'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
            ] LOOP
                IF pg_catalog.has_table_privilege(
                    v_role,pg_catalog.format('public.%I',v_table),v_privilege
                ) THEN
                    RAISE EXCEPTION 'Capability role % has direct % privilege on public.%',v_role,v_privilege,v_table;
                END IF;
            END LOOP;
            FOREACH v_privilege IN ARRAY ARRAY['SELECT','INSERT','UPDATE','REFERENCES'] LOOP
                IF pg_catalog.has_any_column_privilege(
                    v_role,pg_catalog.format('public.%I',v_table),v_privilege
                ) THEN
                    RAISE EXCEPTION 'Capability role % has direct column % privilege on public.%',v_role,v_privilege,v_table;
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;

    -- Match the complete function surface required by the runner preflight.
    -- Worker and verifier EXECUTE grants are mutually exclusive.
    FOREACH v_proc IN ARRAY ARRAY[
        'public.jas_si_agent_task_claim(uuid,integer)'::regprocedure::oid,
        'public.jas_si_agent_task_claim_targeted(uuid,uuid,integer)'::regprocedure::oid,
        'public.jas_si_agent_task_renew(uuid,uuid,bigint,integer)'::regprocedure::oid,
        'public.jas_si_agent_task_ack_cancel(uuid,uuid,bigint)'::regprocedure::oid,
        'public.jas_si_agent_task_report(uuid,uuid,bigint,jsonb)'::regprocedure::oid,
        'public.jas_si_agent_task_fail(uuid,uuid,bigint,text,integer)'::regprocedure::oid
    ] LOOP
        IF NOT pg_catalog.has_function_privilege('jas_si_agent_worker',v_proc,'EXECUTE')
           OR pg_catalog.has_function_privilege('jas_si_agent_verifier',v_proc,'EXECUTE')
           OR EXISTS (
               SELECT 1 FROM pg_catalog.aclexplode(
                   COALESCE((SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
                            pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)))
               ) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
           ) THEN
            RAISE EXCEPTION 'Worker function EXECUTE boundary invalid for %',v_proc::regprocedure;
        END IF;
    END LOOP;

    FOREACH v_proc IN ARRAY ARRAY[
        'public.jas_si_agent_task_verification_claim(integer,integer)'::regprocedure::oid,
        'public.jas_si_agent_task_verification_claim_targeted(uuid,integer)'::regprocedure::oid,
        'public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text)'::regprocedure::oid,
        'public.jas_si_agent_task_verification_release(uuid,uuid,uuid)'::regprocedure::oid,
        'public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)'::regprocedure::oid,
        'public.jas_si_agent_evidence_request_claim(integer,integer)'::regprocedure::oid,
        'public.jas_si_agent_evidence_request_claim_targeted(uuid,integer)'::regprocedure::oid,
        'public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text)'::regprocedure::oid,
        'public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)'::regprocedure::oid
    ] LOOP
        IF NOT pg_catalog.has_function_privilege('jas_si_agent_verifier',v_proc,'EXECUTE')
           OR pg_catalog.has_function_privilege('jas_si_agent_worker',v_proc,'EXECUTE')
           OR EXISTS (
               SELECT 1 FROM pg_catalog.aclexplode(
                   COALESCE((SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
                            pg_catalog.acldefault('f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)))
               ) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
           ) THEN
            RAISE EXCEPTION 'Verifier function EXECUTE boundary invalid for %',v_proc::regprocedure;
        END IF;
    END LOOP;
END
$assert$;
