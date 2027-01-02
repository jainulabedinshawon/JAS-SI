-- Restore bounded retry and expired-final-attempt guards after the
-- evidence-recollection migration replaces the ordinary verifier claim routine.
-- Preserve the evidence-request exclusion so ordinary verification cannot race
-- a pending or claimed evidence-only request.

GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_agent_task_verification_claim(
    p_limit integer DEFAULT 10,
    p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    task_id uuid,tenant_id uuid,task_type text,input_payload jsonb,
    result_payload jsonb,reported_at timestamptz,verifier_claim_token uuid
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_agent_verifier','MEMBER') THEN
        RAISE EXCEPTION 'Verifier identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 20
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RAISE EXCEPTION 'Invalid verifier claim bounds' USING ERRCODE='22023';
    END IF;

    -- A verifier that crashes on its final permitted attempt is moved to
    -- Human Review after lease expiry. Do not interfere with an evidence
    -- recollection request: that workflow owns its paired task/request cleanup.
    UPDATE public.jas_si_agent_tasks q
       SET status='human_review_required',
           verifier_claim_token=NULL,
           verifier_claimed_at=NULL,
           verifier_lease_expires_at=NULL,
           verifier_next_attempt_at=NULL,
           verifier_last_status='INCONCLUSIVE',
           verifier_last_reason='VERIFIER_LEASE_EXPIRED_AFTER_RETRY_LIMIT',
           error_code='VERIFICATION_RETRY_EXHAUSTED',
           updated_at=v_now
     WHERE q.status='awaiting_verification'
       AND q.verifier_attempt_count>=3
       AND q.verifier_claim_token IS NOT NULL
       AND q.verifier_lease_expires_at<=v_now
       AND NOT EXISTS (
           SELECT 1
             FROM public.jas_si_agent_evidence_requests r
            WHERE r.task_id=q.task_id
              AND r.tenant_id=q.tenant_id
              AND r.status IN ('pending','claimed')
       );

    RETURN QUERY
    WITH candidates AS (
        SELECT q.task_id
          FROM public.jas_si_agent_tasks q
         WHERE q.status='awaiting_verification'
           AND q.task_type='github.read_repository'
           AND q.result_payload IS NOT NULL
           AND q.reported_at IS NOT NULL
           AND q.verifier_attempt_count<3
           AND q.verifier_next_attempt_at<=v_now
           AND (q.verifier_claim_token IS NULL
                OR q.verifier_lease_expires_at<=v_now)
           AND NOT EXISTS (
               SELECT 1
                 FROM public.jas_si_agent_evidence_requests r
                WHERE r.task_id=q.task_id
                  AND r.tenant_id=q.tenant_id
                  AND r.status IN ('pending','claimed')
           )
         ORDER BY q.verifier_next_attempt_at,q.reported_at,q.task_id
         LIMIT p_limit
         FOR UPDATE OF q SKIP LOCKED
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

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

REVOKE ALL ON FUNCTION public.jas_si_agent_task_verification_claim(integer,integer)
    FROM PUBLIC,jas_si_agent_worker,jas_si_agent_worker_login,
         jas_si_agent_verifier_login,jas_si_runtime,jas_si_provisioner;
GRANT EXECUTE ON FUNCTION public.jas_si_agent_task_verification_claim(integer,integer)
    TO jas_si_agent_verifier;

DO $assert$
DECLARE
    v_proc oid := pg_catalog.to_regprocedure(
        'public.jas_si_agent_task_verification_claim(integer,integer)'
    )::oid;
    v_owner text;
BEGIN
    SELECT pg_catalog.pg_get_userbyid(p.proowner)
      INTO v_owner
      FROM pg_catalog.pg_proc p
     WHERE p.oid=v_proc;

    IF v_proc IS NULL
       OR v_owner<>'jas_si_agent_task_owner'
       OR NOT (SELECT p.prosecdef FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR NOT (SELECT COALESCE(p.proconfig,ARRAY[]::text[])
                         @> ARRAY['search_path=pg_catalog']::text[]
                 FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
       OR EXISTS (
           SELECT 1
             FROM pg_catalog.aclexplode(
                 COALESCE(
                     (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
                     pg_catalog.acldefault(
                         'f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
                     )
                 )
             ) acl
            WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
       OR NOT pg_catalog.has_function_privilege(
           'jas_si_agent_verifier',v_proc,'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
           'jas_si_agent_worker',v_proc,'EXECUTE'
       )
       OR EXISTS (
           SELECT 1
             FROM pg_catalog.aclexplode(
                 COALESCE(
                     (SELECT p.proacl FROM pg_catalog.pg_proc p WHERE p.oid=v_proc),
                     pg_catalog.acldefault(
                         'f',(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
                     )
                 )
             ) acl
            WHERE acl.privilege_type='EXECUTE'
              AND acl.grantee<>(SELECT p.proowner FROM pg_catalog.pg_proc p WHERE p.oid=v_proc)
              AND acl.grantee<>(SELECT r.oid FROM pg_catalog.pg_roles r
                                  WHERE r.rolname='jas_si_agent_verifier')
       )
       OR pg_catalog.has_table_privilege(
           'jas_si_agent_verifier','public.jas_si_agent_tasks','SELECT'
       )
       OR pg_catalog.has_table_privilege(
           'jas_si_agent_verifier','public.jas_si_agent_tasks','UPDATE'
       ) THEN
        RAISE EXCEPTION 'Verifier claim retry/security boundary is invalid';
    END IF;
END
$assert$;
