"""Exercise the Worker/Verifier login boundary with a Neon-like grantor graph.

This runs only against the disposable PostgreSQL service used by migration CI.
It never connects to Neon or any shared environment.
"""
from __future__ import annotations

import os
from pathlib import Path
import uuid

import psycopg


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def main() -> None:
    dsn = os.environ["JAS_SI_MIGRATION_REPLAY_DATABASE_URL"]
    migration = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "jas_si_agent"
        / "migrations"
        / "20261214_agent_login_set_role_boundary.sql"
    ).read_text(encoding="utf-8")

    pairs = (
        ("jas_si_agent_worker_login", "jas_si_agent_worker"),
        ("jas_si_agent_verifier_login", "jas_si_agent_verifier"),
    )

    # The disposable migration replay DB is bootstrapped by its superuser.
    # Login attributes are provisioned by the administrator; the migration
    # runs as neondb_owner, which intentionally cannot ALTER ROLE.
    # Rebuild the membership graph to model Neon grantor/options topology.
    with psycopg.connect(dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            for login, capability in pairs:
                cur.execute(
                    "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=%s), "
                    "EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=%s)",
                    (login, capability),
                )
                login_exists, capability_exists = cur.fetchone()
                require(login_exists, f"Required login role missing: {login}")
                require(capability_exists, f"Required capability role missing: {capability}")
                cur.execute(f'ALTER ROLE "{login}" NOINHERIT')
                # Remove the pre-existing direct cloud_admin membership grant
                # from the clean migration chain before constructing the
                # intended cloud_admin -> neondb_owner -> login grant path.
                cur.execute(
                    f'REVOKE "{capability}" FROM "{login}" GRANTED BY cloud_admin'
                )
                # Reset the cloud_admin -> neondb_owner ADMIN grant, but leave
                # neondb_owner's own SET-only capability membership intact.
                cur.execute(f'REVOKE "{login}" FROM neondb_owner')

            # cloud_admin is the upstream managed grantor. It delegates ADMIN
            # OPTION to neondb_owner, which then grants the login membership.
            cur.execute("SET SESSION AUTHORIZATION cloud_admin")
            for login, capability in pairs:
                cur.execute(
                    f'GRANT "{capability}" TO neondb_owner '
                    "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
                )
                cur.execute(
                    f'GRANT "{login}" TO neondb_owner '
                    "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
                )
            cur.execute("RESET SESSION AUTHORIZATION")

            # Remove only the direct neondb_owner grant before recreating it;
            # PostgreSQL 16 tracks membership rows per grantor.
            # neondb_owner is the direct grantor of the login-to-capability
            # memberships. Rebuild only those rows with deliberately bad
            # INHERIT options; never revoke the upstream capability grants.
            cur.execute("SET SESSION AUTHORIZATION neondb_owner")
            for login, capability in pairs:
                cur.execute(f'REVOKE "{capability}" FROM "{login}" GRANTED BY neondb_owner')
                cur.execute(
                    f'GRANT "{capability}" TO "{login}" '
                    "WITH ADMIN FALSE, INHERIT TRUE, SET TRUE"
                )
            cur.execute("RESET SESSION AUTHORIZATION")

            # Run the actual migration under the same database principal that
            # owns the direct grants. It can repair its membership options but
            # intentionally has no CREATEROLE authority to ALTER LOGIN roles.
            cur.execute("SET SESSION AUTHORIZATION neondb_owner")
            cur.execute(migration, prepare=False)
            cur.execute("RESET SESSION AUTHORIZATION")

            for login, capability in pairs:
                cur.execute(
                    """
                    SELECT role.rolinherit,
                           membership.inherit_option,
                           membership.set_option,
                           membership.admin_option,
                           membership.grantor::regrole::text
                      FROM pg_catalog.pg_roles role
                      JOIN pg_catalog.pg_auth_members membership
                        ON membership.member=role.oid
                      JOIN pg_catalog.pg_roles granted
                        ON granted.oid=membership.roleid
                     WHERE role.rolname=%s AND granted.rolname=%s
                    """,
                    (login, capability),
                )
                row = cur.fetchone()
                require(row is not None, f"Migration removed expected membership: {login}")
                rolinherit, inherit_option, set_option, admin_option, grantor = row
                require(rolinherit is False, f"{login} still has INHERIT enabled")
                require(inherit_option is False, f"{login} membership still inherits")
                require(set_option is True, f"{login} membership cannot SET ROLE")
                require(admin_option is False, f"{login} unexpectedly has ADMIN OPTION")
                require(grantor == "neondb_owner", f"{login} grantor changed unexpectedly: {grantor}")

    # Exercise the actual SECURITY DEFINER trigger with distinct database
    # principals. The fixture table keeps this regression isolated from task
    # data while invoking the exact trigger function installed by migration.
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT EXISTS (
                       SELECT 1 FROM pg_catalog.pg_trigger
                        WHERE tgrelid='public.jas_si_agent_tasks'::regclass
                          AND tgname='jas_si_agent_task_db_principal_guard'
                          AND NOT tgisinternal
                   )"""
            )
            require(cur.fetchone()[0] is True, "Principal-binding trigger is not attached to the task table")

    fixture = "jas_si_agent_db_principal_binding_test"
    instance_pairs = (
        ("jas_si_agent_worker_login_bind_a", "jas_si_agent_worker"),
        ("jas_si_agent_worker_login_bind_b", "jas_si_agent_worker"),
        ("jas_si_agent_verifier_login_bind_a", "jas_si_agent_verifier"),
        ("jas_si_agent_verifier_login_bind_b", "jas_si_agent_verifier"),
    )
    with psycopg.connect(dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(f"DROP TABLE IF EXISTS public.{fixture}")
            for login, capability in instance_pairs:
                cur.execute(f'DROP ROLE IF EXISTS "{login}"')
                cur.execute(
                    f'CREATE ROLE "{login}" LOGIN NOINHERIT NOSUPERUSER '
                    "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                )
                cur.execute(
                    f'GRANT "{capability}" TO "{login}" '
                    "WITH ADMIN FALSE, INHERIT FALSE, SET TRUE"
                )
            cur.execute(
                f"""CREATE TABLE public.{fixture} (
                    id integer PRIMARY KEY,
                    lease_owner text,
                    lease_expires_at timestamptz,
                    lease_fence bigint NOT NULL DEFAULT 0,
                    lease_owner_principal name,
                    verifier_claim_token uuid,
                    verifier_claimed_at timestamptz,
                    verifier_lease_expires_at timestamptz,
                    verifier_claim_owner name
                )"""
            )
            cur.execute(
                f"""CREATE TRIGGER jas_si_agent_db_principal_test_guard
                    BEFORE UPDATE ON public.{fixture}
                    FOR EACH ROW
                    EXECUTE FUNCTION public.jas_si_agent_task_bind_db_principal()"""
            )
            # INSERT does not fire the UPDATE guard: these two rows model
            # pre-migration active leases/claims with no bound DB principal.
            cur.execute(
                f"""INSERT INTO public.{fixture}(
                       id,lease_owner,lease_expires_at,
                       verifier_claim_token,verifier_claimed_at,
                       verifier_lease_expires_at
                   ) VALUES
                       (1,NULL,NULL,NULL,NULL,NULL),
                       (2,NULL,NULL,NULL,NULL,NULL),
                       (3,'legacy-worker',clock_timestamp()+interval '20 seconds',NULL,NULL,NULL),
                       (4,NULL,NULL,pg_catalog.gen_random_uuid(),clock_timestamp(),
                        clock_timestamp()+interval '20 seconds')"""
            )
            cur.execute(
                f"GRANT SELECT,UPDATE ON public.{fixture} "
                "TO jas_si_agent_worker,jas_si_agent_verifier"
            )

    def as_instance(login: str, capability: str, statement: str, params=()) -> None:
        with psycopg.connect(dsn, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(f'SET SESSION AUTHORIZATION "{login}"')
                cur.execute(f'SET ROLE "{capability}"')
                cur.execute(statement, params)

    def expect_principal_denied(label: str, login: str, capability: str, statement: str, params=()) -> None:
        try:
            as_instance(login, capability, statement, params)
        except psycopg.Error as exc:
            require(exc.sqlstate == "42501", f"{label} failed with unexpected SQLSTATE: {exc.sqlstate}")
            print(f"PASS: {label} rejected by database-principal trigger")
            return
        raise SystemExit(f"FAIL: {label} crossed the database-principal boundary")

    worker_a, worker_b = instance_pairs[0][0], instance_pairs[1][0]
    verifier_a, verifier_b = instance_pairs[2][0], instance_pairs[3][0]
    worker_role = "jas_si_agent_worker"
    verifier_role = "jas_si_agent_verifier"

    as_instance(
        worker_a, worker_role,
        f"""UPDATE public.{fixture}
               SET lease_owner='worker-a',
                   lease_expires_at=clock_timestamp()+interval '2 seconds',
                   lease_fence=1
             WHERE id=1""",
    )
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"SELECT lease_owner_principal::text FROM public.{fixture} WHERE id=1"
            )
            require(cur.fetchone()[0] == worker_a, "Worker lease was not bound to session_user")
    expect_principal_denied(
        "second Worker cannot renew a live lease owned by another login",
        worker_b, worker_role,
        f"""UPDATE public.{fixture}
               SET lease_expires_at=clock_timestamp()+interval '10 seconds'
             WHERE id=1""",
    )
    as_instance(
        worker_a, worker_role,
        f"""UPDATE public.{fixture}
               SET lease_expires_at=clock_timestamp()+interval '2 seconds'
             WHERE id=1""",
    )
    with psycopg.connect(dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_catalog.pg_sleep(2.1)")
    as_instance(
        worker_b, worker_role,
        f"""UPDATE public.{fixture}
               SET lease_owner=NULL,lease_expires_at=NULL
             WHERE id=1""",
    )
    as_instance(
        worker_b, worker_role,
        f"""UPDATE public.{fixture}
               SET lease_owner='worker-b',
                   lease_expires_at=clock_timestamp()+interval '10 seconds',
                   lease_fence=2
             WHERE id=1""",
    )
    expect_principal_denied(
        "former Worker cannot clear or mutate a reclaimed live lease",
        worker_a, worker_role,
        f"""UPDATE public.{fixture}
               SET lease_owner=NULL,lease_expires_at=NULL
             WHERE id=1""",
    )
    expect_principal_denied(
        "legacy unbound Worker lease cannot be adopted while active",
        worker_a, worker_role,
        f"""UPDATE public.{fixture}
               SET lease_expires_at=clock_timestamp()+interval '10 seconds'
             WHERE id=3""",
    )

    verifier_token_a, verifier_token_b = uuid.uuid4(), uuid.uuid4()
    as_instance(
        verifier_a, verifier_role,
        f"""UPDATE public.{fixture}
               SET verifier_claim_token=%s,
                   verifier_claimed_at=clock_timestamp(),
                   verifier_lease_expires_at=clock_timestamp()+interval '2 seconds'
             WHERE id=2""",
        (verifier_token_a,),
    )
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"SELECT verifier_claim_owner::text FROM public.{fixture} WHERE id=2"
            )
            require(cur.fetchone()[0] == verifier_a, "Verifier claim was not bound to session_user")
    expect_principal_denied(
        "second Verifier cannot mutate a live claim owned by another login",
        verifier_b, verifier_role,
        f"""UPDATE public.{fixture}
               SET verifier_lease_expires_at=clock_timestamp()+interval '10 seconds'
             WHERE id=2""",
    )
    as_instance(
        verifier_a, verifier_role,
        f"""UPDATE public.{fixture}
               SET verifier_lease_expires_at=clock_timestamp()+interval '2 seconds'
             WHERE id=2""",
    )
    with psycopg.connect(dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_catalog.pg_sleep(2.1)")
    as_instance(
        verifier_b, verifier_role,
        f"""UPDATE public.{fixture}
               SET verifier_claim_token=%s,
                   verifier_claimed_at=clock_timestamp(),
                   verifier_lease_expires_at=clock_timestamp()+interval '10 seconds'
             WHERE id=2""",
        (verifier_token_b,),
    )
    expect_principal_denied(
        "former Verifier cannot clear or finalize another login's live claim",
        verifier_a, verifier_role,
        f"""UPDATE public.{fixture}
               SET verifier_claim_token=NULL,
                   verifier_claimed_at=NULL,
                   verifier_lease_expires_at=NULL
             WHERE id=2""",
    )
    expect_principal_denied(
        "legacy unbound Verifier claim cannot be adopted while active",
        verifier_a, verifier_role,
        f"""UPDATE public.{fixture}
               SET verifier_claim_token=%s
             WHERE id=4""",
        (uuid.uuid4(),),
    )

    with psycopg.connect(dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(f"DROP TABLE public.{fixture}")
            for login, capability in instance_pairs:
                cur.execute(f'REVOKE "{capability}" FROM "{login}"')
                cur.execute(f'DROP ROLE "{login}"')

    print(
        "PASS: Neon-like cloud_admin -> neondb_owner -> Worker/Verifier "
        "grantor graph; migration executed as neondb_owner; base logins "
        "verified NOINHERIT / SET-only / non-admin; cross-login lease and "
        "verifier claim fencing plus legacy fail-closed behavior passed."
    )


if __name__ == "__main__":
    main()
