"""Exercise both real supervisor entry points against isolated PostgreSQL.

The database contains only empty-queue lifecycle routines. This proves the
actual startup preflight, dedicated login/SET ROLE, store calls, polling loops,
and /health -> /ready transition without creating or dispatching a task.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from uuid import uuid4

import psycopg


ADMIN_DSN = os.environ["JAS_SI_TEST_ADMIN_DSN"]
WORKER_DSN = os.environ["JAS_SI_TEST_WORKER_DSN"]
VERIFIER_DSN = os.environ["JAS_SI_TEST_VERIFIER_DSN"]
WORKER_LOGIN = "jas_si_agent_worker_login"
VERIFIER_LOGIN = "jas_si_agent_verifier_login"


def _port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _setup_database() -> None:
    statements = [
        "CREATE ROLE jas_si_agent_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
        "CREATE ROLE jas_si_agent_verifier NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
        "CREATE ROLE jas_si_agent_worker_login LOGIN PASSWORD 'worker-ci-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
        "CREATE ROLE jas_si_agent_verifier_login LOGIN PASSWORD 'verifier-ci-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
        "GRANT jas_si_agent_worker TO jas_si_agent_worker_login WITH ADMIN FALSE, INHERIT FALSE, SET TRUE",
        "GRANT jas_si_agent_verifier TO jas_si_agent_verifier_login WITH ADMIN FALSE, INHERIT FALSE, SET TRUE",
        "CREATE TABLE public.jas_si_agent_tasks (task_id uuid PRIMARY KEY)",
        "CREATE TABLE public.jas_si_agent_evidence_records (evidence_id uuid PRIMARY KEY)",
        "CREATE TABLE public.jas_si_agent_evidence_requests (request_id uuid PRIMARY KEY)",
        """
        CREATE FUNCTION public.jas_si_agent_task_claim(uuid,integer)
        RETURNS TABLE(task_id uuid,tenant_id uuid,task_type text,input_payload jsonb,
                      attempt_count integer,max_attempts integer,lease_fence bigint,
                      lease_expires_at timestamptz)
        LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN; END $$
        """,
        "CREATE FUNCTION public.jas_si_agent_task_renew(uuid,uuid,bigint,integer) RETURNS boolean LANGUAGE sql AS $$ SELECT false $$",
        "CREATE FUNCTION public.jas_si_agent_task_ack_cancel(uuid,uuid,bigint) RETURNS boolean LANGUAGE sql AS $$ SELECT false $$",
        "CREATE FUNCTION public.jas_si_agent_task_report(uuid,uuid,bigint,jsonb) RETURNS boolean LANGUAGE sql AS $$ SELECT false $$",
        "CREATE FUNCTION public.jas_si_agent_task_fail(uuid,uuid,bigint,text,integer) RETURNS text LANGUAGE sql AS $$ SELECT 'queued'::text $$",
        """
        CREATE FUNCTION public.jas_si_agent_task_verification_claim(integer,integer)
        RETURNS TABLE(task_id uuid,tenant_id uuid,task_type text,input_payload jsonb,
                      result_payload jsonb,reported_at timestamptz,verifier_claim_token uuid)
        LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN; END $$
        """,
        "CREATE FUNCTION public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text) RETURNS text LANGUAGE sql AS $$ SELECT 'retry'::text $$",
        "CREATE FUNCTION public.jas_si_agent_task_verification_release(uuid,uuid,uuid) RETURNS boolean LANGUAGE sql AS $$ SELECT false $$",
        "CREATE FUNCTION public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) RETURNS boolean LANGUAGE sql AS $$ SELECT false $$",
        """
        CREATE FUNCTION public.jas_si_agent_evidence_request_claim(integer,integer)
        RETURNS TABLE(request_id uuid,task_id uuid,tenant_id uuid,task_type text,
                      input_payload jsonb,result_payload jsonb,claim_token uuid)
        LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN; END $$
        """,
        "CREATE FUNCTION public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text) RETURNS text LANGUAGE sql AS $$ SELECT 'retry'::text $$",
        "CREATE FUNCTION public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) RETURNS boolean LANGUAGE sql AS $$ SELECT false $$",
    ]
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        with conn.cursor() as cur:
            for statement in statements:
                cur.execute(statement)
            worker_signatures = (
                "public.jas_si_agent_task_claim(uuid,integer)",
                "public.jas_si_agent_task_renew(uuid,uuid,bigint,integer)",
                "public.jas_si_agent_task_ack_cancel(uuid,uuid,bigint)",
                "public.jas_si_agent_task_report(uuid,uuid,bigint,jsonb)",
                "public.jas_si_agent_task_fail(uuid,uuid,bigint,text,integer)",
            )
            verifier_signatures = (
                "public.jas_si_agent_task_verification_claim(integer,integer)",
                "public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text)",
                "public.jas_si_agent_task_verification_release(uuid,uuid,uuid)",
                "public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
                "public.jas_si_agent_evidence_request_claim(integer,integer)",
                "public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text)",
                "public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
            )
            for signature in worker_signatures:
                cur.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
                cur.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO jas_si_agent_worker")
            for signature in verifier_signatures:
                cur.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
                cur.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO jas_si_agent_verifier")


def _status(port: int, path: str) -> int | None:
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}{path}", timeout=1
        ) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except (OSError, TimeoutError, urllib.error.URLError):
        return None


def _exercise_supervisor(module: str, env: dict[str, str], label: str) -> None:
    port = _port()
    process_env = dict(os.environ)
    process_env.update(env)
    process_env.update({
        "PYTHONPATH": "src",
        "JAS_SI_AGENT_HEALTH_PORT": str(port),
        "JAS_SI_AGENT_HEALTH_BIND_HOST": "127.0.0.1",
    })
    log = open(os.devnull, "w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, "-m", module],
        env=process_env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and _status(port, "/health") != 200:
            if process.poll() is not None:
                raise AssertionError(f"{label} supervisor exited before health startup")
            time.sleep(0.05)

        if _status(port, "/health") != 200:
            raise AssertionError(f"{label} supervisor liveness endpoint did not start")

        # The test claim routines deliberately sleep. The real supervisor must
        # remain not-ready until its first complete database polling cycle ends.
        if _status(port, "/ready") != 503:
            raise AssertionError(f"{label} supervisor became ready before its DB poll completed")

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and _status(port, "/ready") != 200:
            if process.poll() is not None:
                raise AssertionError(f"{label} supervisor exited before readiness")
            time.sleep(0.05)

        if _status(port, "/ready") != 200:
            raise AssertionError(f"{label} supervisor did not become ready after DB poll")
        print(f"PASS: real {label} supervisor completed PostgreSQL preflight and became ready")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        log.close()


def main() -> None:
    _setup_database()
    _exercise_supervisor(
        "jas_si_agent.agent_task_worker_supervisor",
        {
            "JAS_SI_AGENT_WORKER_DSN": WORKER_DSN,
            "JAS_SI_AGENT_WORKER_ID": str(uuid4()),
            "JAS_SI_AGENT_WORKER_POLL_SECONDS": "0.2",
        },
        "Worker",
    )
    _exercise_supervisor(
        "jas_si_agent.agent_task_verifier_supervisor",
        {
            "JAS_SI_AGENT_VERIFIER_DSN": VERIFIER_DSN,
            "JAS_SI_AGENT_VERIFIER_POLL_SECONDS": "0.2",
            "JAS_SI_AGENT_VERIFIER_BATCH_SIZE": "1",
        },
        "Verifier",
    )


if __name__ == "__main__":
    main()
