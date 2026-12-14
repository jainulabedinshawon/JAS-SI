-- Atomically acknowledge an inbox lease only when its current GitHub
-- Installation snapshot matches the database-owned terminal claim/bindings.
GRANT CREATE ON SCHEMA public TO jas_si_agent_task_owner;
SET LOCAL ROLE jas_si_agent_task_owner;

CREATE OR REPLACE FUNCTION public.jas_si_github_webhook_mark_processed_verified(
    p_delivery_id text,
    p_webhook_claim_token uuid,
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
    v_delivery public.jas_si_github_webhook_inbox%ROWTYPE;
    v_now timestamptz;
    v_matches boolean;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user,'jas_si_github_reconciler','MEMBER') THEN
        RAISE EXCEPTION 'GitHub reconciler identity is not authorized' USING ERRCODE='42501';
    END IF;
    IF p_delivery_id IS NULL OR p_delivery_id !~ '^[A-Za-z0-9-]{1,128}$'
       OR p_webhook_claim_token IS NULL
       OR p_installation_id IS NULL OR p_installation_id<=0 THEN
        RAISE EXCEPTION 'Invalid verified webhook acknowledgement input' USING ERRCODE='22023';
    END IF;

    SELECT d.* INTO v_delivery
      FROM public.jas_si_github_webhook_inbox d
     WHERE d.delivery_id=p_delivery_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    v_now:=pg_catalog.clock_timestamp();
    IF v_delivery.status<>'PROCESSING'
       OR v_delivery.installation_id<>p_installation_id
       OR v_delivery.lease_token IS DISTINCT FROM p_webhook_claim_token
       OR v_delivery.lease_expires_at IS NULL
       OR v_delivery.lease_expires_at<=v_now THEN
        RETURN false;
    END IF;

    v_matches:=public.jas_si_github_installation_snapshot_matches(
        p_installation_id,p_app_id,p_account_id,p_account_login,p_account_type,
        p_suspended,p_missing,p_repositories
    );
    IF NOT v_matches THEN
        RETURN false;
    END IF;

    UPDATE public.jas_si_github_webhook_inbox
       SET status='PROCESSED',processed_at=v_now,
           lease_expires_at=NULL,lease_token=NULL,last_error_code=NULL
     WHERE delivery_id=p_delivery_id AND status='PROCESSING'
       AND lease_token=p_webhook_claim_token AND lease_expires_at>v_now;
    RETURN FOUND;
END;
$function$;

REVOKE ALL ON FUNCTION public.jas_si_github_webhook_mark_processed_verified(
    text,uuid,bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jas_si_github_webhook_mark_processed_verified(
    text,uuid,bigint,bigint,bigint,text,text,boolean,boolean,jsonb
) TO jas_si_github_reconciler;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_task_owner;

DO $assert$
DECLARE v_proc oid;
BEGIN
    v_proc:='public.jas_si_github_webhook_mark_processed_verified(text,uuid,bigint,bigint,bigint,text,text,boolean,boolean,jsonb)'::regprocedure;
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
             'public.jas_si_github_webhook_inbox','SELECT')
       OR pg_catalog.has_table_privilege('jas_si_github_reconciler',
             'public.jas_si_github_webhook_inbox','UPDATE') THEN
        RAISE EXCEPTION 'Verified webhook acknowledgement security boundary is invalid';
    END IF;
END
$assert$;
