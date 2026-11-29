-- Bind each Human Review event to the exact tenant that owns its task.
-- The reviewer account ID is derived from the authenticated customer session
-- by the API; customer identity may live behind a separate database boundary.
-- This FK prevents a valid task ID from being paired with another tenant ID.

DO $preflight$
BEGIN
    IF pg_catalog.to_regclass('public.jas_si_agent_tasks') IS NULL
       OR pg_catalog.to_regclass('public.jas_si_agent_task_review_events') IS NULL
       OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_roles
            WHERE rolname='jas_si_agent_task_owner'
       )
       OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_roles
            WHERE rolname='jas_si_agent_review_audit_owner'
       ) THEN
        RAISE EXCEPTION 'Human Review tenant-pair migration prerequisites are missing';
    END IF;
END
$preflight$;

-- task_id is already a primary key, so the pair is logically unique. PostgreSQL
-- still requires a matching unique key for a composite foreign-key reference.
-- jas_si_agent_tasks is owned by neondb_owner in the canonical
-- migration chain. Create the supporting unique index and grant the temporary
-- FK privilege as that actual owner, not as the task routine role.
CREATE UNIQUE INDEX IF NOT EXISTS jas_si_agent_tasks_task_tenant_pair_uq
    ON public.jas_si_agent_tasks(task_id,tenant_id);
GRANT REFERENCES (task_id,tenant_id) ON TABLE public.jas_si_agent_tasks
    TO jas_si_agent_review_audit_owner;

GRANT CREATE ON SCHEMA public TO jas_si_agent_review_audit_owner;
SET LOCAL ROLE jas_si_agent_review_audit_owner;

-- Remove the original single-column FK; the composite FK below subsumes it.
ALTER TABLE public.jas_si_agent_task_review_events
    DROP CONSTRAINT IF EXISTS jas_si_agent_task_review_events_task_id_fkey;

DO $constraint$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_constraint
         WHERE conrelid='public.jas_si_agent_task_review_events'::regclass
           AND conname='jas_si_agent_task_review_events_task_tenant_fk'
    ) THEN
        ALTER TABLE public.jas_si_agent_task_review_events
            ADD CONSTRAINT jas_si_agent_task_review_events_task_tenant_fk
            FOREIGN KEY (task_id,tenant_id)
            REFERENCES public.jas_si_agent_tasks(task_id,tenant_id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
            NOT VALID;
    END IF;
END
$constraint$;

ALTER TABLE public.jas_si_agent_task_review_events
    VALIDATE CONSTRAINT jas_si_agent_task_review_events_task_tenant_fk;

RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM jas_si_agent_review_audit_owner;

-- FK metadata persists independently of the REFERENCES grant. Do not leave
-- the audit owner with a permanent REFERENCES capability on the task table.
-- The migration executor is the task table owner, so it can revoke
-- the temporary REFERENCES privilege after the composite FK is installed.
REVOKE REFERENCES (task_id,tenant_id) ON TABLE public.jas_si_agent_tasks
    FROM jas_si_agent_review_audit_owner;

DO $assert$
DECLARE
    v_task_id_attnum smallint;
    v_tenant_id_attnum smallint;
BEGIN
    SELECT attnum INTO v_task_id_attnum
      FROM pg_catalog.pg_attribute
     WHERE attrelid='public.jas_si_agent_task_review_events'::regclass
       AND attname='task_id' AND attnum>0 AND NOT attisdropped;
    SELECT attnum INTO v_tenant_id_attnum
      FROM pg_catalog.pg_attribute
     WHERE attrelid='public.jas_si_agent_task_review_events'::regclass
       AND attname='tenant_id' AND attnum>0 AND NOT attisdropped;

    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_constraint c
         WHERE c.conrelid='public.jas_si_agent_task_review_events'::regclass
           AND c.confrelid='public.jas_si_agent_tasks'::regclass
           AND c.conname='jas_si_agent_task_review_events_task_tenant_fk'
           AND c.contype='f' AND c.convalidated
           AND c.conkey=ARRAY[v_task_id_attnum,v_tenant_id_attnum]::smallint[]
           AND c.confkey=ARRAY[
               (SELECT attnum FROM pg_catalog.pg_attribute
                 WHERE attrelid='public.jas_si_agent_tasks'::regclass
                   AND attname='task_id' AND attnum>0 AND NOT attisdropped),
               (SELECT attnum FROM pg_catalog.pg_attribute
                 WHERE attrelid='public.jas_si_agent_tasks'::regclass
                   AND attname='tenant_id' AND attnum>0 AND NOT attisdropped)
           ]::smallint[]
    ) THEN
        RAISE EXCEPTION 'Human Review task/tenant composite foreign key is missing or invalid';
    END IF;
    IF pg_catalog.has_column_privilege(
        'jas_si_agent_review_audit_owner',
        'public.jas_si_agent_tasks','task_id','REFERENCES'
    ) OR pg_catalog.has_column_privilege(
        'jas_si_agent_review_audit_owner',
        'public.jas_si_agent_tasks','tenant_id','REFERENCES'
    ) THEN
        RAISE EXCEPTION 'Review audit owner retained unnecessary task REFERENCES privilege';
    END IF;
END
$assert$;
