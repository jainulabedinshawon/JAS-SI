-- Remove an unnecessary trigger-creation capability from the task routine owner.
-- The append-only review-audit owner creates and owns review-event triggers;
-- the task owner needs only the narrowly scoped REFERENCES column grant.
SET LOCAL ROLE jas_si_agent_review_audit_owner;
REVOKE TRIGGER ON TABLE public.jas_si_agent_task_review_events
    FROM jas_si_agent_task_owner;
RESET ROLE;

DO $block$
BEGIN
    IF pg_catalog.has_table_privilege(
        'jas_si_agent_task_owner',
        'public.jas_si_agent_task_review_events',
        'TRIGGER'
    ) THEN
        RAISE EXCEPTION 'Task owner retains review-audit TRIGGER privilege';
    END IF;
END
$block$;
