"""PostgreSQL-backed, tenant-scoped API key lifecycle.

Raw API tokens are returned once at issuance and are never persisted.
The pepper must be loaded from a secret manager, not PostgreSQL or source control.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import time
import hmac
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

logger = logging.getLogger(__name__)

KEY_PREFIX = "jassi_live_"
KEY_SECRET_BYTES = 32
PEPPER_VERSION = 1
ALLOWED_SCOPES = frozenset({
    "authorization:check",
    "outcomes:submit",
    "github:evidence:verify",
    "usage:read",
    "agent:tasks:read",
    "agent:tasks:write",
})


class ApiKeyError(ValueError):
    """Raised when API-key input or lifecycle operations are invalid."""


@dataclass(frozen=True)
class IssuedApiKey:
    key_id: uuid.UUID
    token: str
    prefix: str
    expires_at: datetime | None


@dataclass(frozen=True)
class AuthenticatedApiKey:
    key_id: uuid.UUID
    tenant_id: uuid.UUID
    tenant_name: str
    scopes: frozenset[str]
    # Request-local proof material for database-bound metering. Never expose in repr.
    candidate_digest: bytes = field(default=b"", repr=False, compare=False)


def _validate_pepper(pepper: bytes) -> None:
    if not isinstance(pepper, bytes) or len(pepper) < 32:
        raise ApiKeyError("API key pepper must contain at least 32 bytes")


def _digest(secret: bytes, pepper: bytes) -> bytes:
    _validate_pepper(pepper)
    return hmac.new(pepper, secret, hashlib.sha256).digest()


def _encode_secret(secret: bytes) -> str:
    return base64.urlsafe_b64encode(secret).decode("ascii").rstrip("=")


def _decode_secret(value: str) -> bytes:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise ApiKeyError("Malformed API key")
    try:
        return base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, TypeError):
        raise ApiKeyError("Malformed API key") from None


def parse_token(token: str) -> tuple[uuid.UUID, bytes]:
    if not isinstance(token, str) or not token.startswith(KEY_PREFIX):
        raise ApiKeyError("Malformed API key")
    parts = token[len(KEY_PREFIX):].split("_", 1)
    if len(parts) != 2 or len(parts[0]) != 32:
        raise ApiKeyError("Malformed API key")
    try:
        key_id = uuid.UUID(hex=parts[0])
        secret = _decode_secret(parts[1])
    except (ValueError, ApiKeyError):
        raise ApiKeyError("Malformed API key") from None
    if len(secret) != KEY_SECRET_BYTES or _encode_secret(secret) != parts[1]:
        # Reject non-canonical Base64url spellings. The decoder can otherwise
        # accept distinct final characters that decode to the same secret bytes.
        raise ApiKeyError("Malformed API key")
    return key_id, secret


class PostgresApiKeyRegistry:
    """Tenant/key metadata operations against the JAS-SI PostgreSQL database."""

    def __init__(self, dsn: str, pepper: bytes, customer_session_pepper: bytes | None = None) -> None:
        if not isinstance(dsn, str) or not dsn.strip():
            raise ApiKeyError("Database DSN is required")
        _validate_pepper(pepper)
        normalized_dsn = dsn.strip()
        if (
            len(normalized_dsn) >= 2
            and normalized_dsn[0] == normalized_dsn[-1]
            and normalized_dsn[0] in ("'", '"')
        ):
            normalized_dsn = normalized_dsn[1:-1].strip()
        if not normalized_dsn:
            raise ApiKeyError("Database DSN is required")
        self._dsn = normalized_dsn
        self._pepper = pepper
        self._customer_session_pepper = customer_session_pepper
        if customer_session_pepper is not None and (not isinstance(customer_session_pepper, bytes) or len(customer_session_pepper) < 32):
            raise ApiKeyError("Customer session pepper must contain at least 32 bytes")

    def _api_key_digest(self, secret: bytes) -> bytes:
        """Derive the API-key candidate digest identically for issue and auth."""
        return _digest(secret, self._pepper)

    def _connect(self, psycopg):
        """Activate the customer-key role only for logins explicitly granted it.

        Dedicated customer login names may be provisioned uniquely per
        environment. Detect the narrowly scoped membership rather than relying
        on a hard-coded login name. Operator/runtime DSNs without that
        membership retain their existing effective role.
        """
        connection = psycopg.connect(self._dsn)
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT session_user, current_user")
                identity = cursor.fetchone()
                if not identity or not identity[0]:
                    raise ApiKeyError("Customer API-key database login identity is unavailable")
                cursor.execute(
                    """SELECT count(membership.roleid),
                              COALESCE(bool_or(membership.roleid = runtime.oid), FALSE),
                              COALESCE(bool_and(
                                  login.rolcanlogin AND NOT login.rolinherit
                                  AND NOT login.rolsuper AND NOT login.rolcreatedb
                                  AND NOT login.rolcreaterole AND NOT login.rolreplication
                                  AND NOT login.rolbypassrls
                                  AND NOT membership.admin_option
                                  AND NOT membership.inherit_option
                                  AND membership.set_option
                              ) FILTER (WHERE membership.roleid = runtime.oid), FALSE)
                       FROM pg_roles AS login
                       CROSS JOIN pg_roles AS runtime
                       LEFT JOIN pg_auth_members AS membership
                         ON membership.member = login.oid
                       WHERE login.rolname = session_user
                         AND runtime.rolname = 'jas_si_customer_key_runtime'
                       GROUP BY login.rolcanlogin, login.rolinherit, login.rolsuper,
                                login.rolcreatedb, login.rolcreaterole,
                                login.rolreplication, login.rolbypassrls, runtime.oid"""
                )
                membership = cursor.fetchone()
                if membership and membership[1]:
                    if membership[0] != 1 or membership[2] is not True:
                        raise ApiKeyError("Customer API-key database login role is not authorized")
                    if identity[1] != "jas_si_customer_key_runtime":
                        if identity[1] != identity[0]:
                            raise ApiKeyError("Customer API-key database connection has an unexpected active role")
                        cursor.execute("SET LOCAL ROLE jas_si_customer_key_runtime")
                    cursor.execute("SELECT session_user, current_user")
                    active = cursor.fetchone()
                    if not active or active[0] != identity[0] or active[1] != "jas_si_customer_key_runtime":
                        raise ApiKeyError("Customer API-key database runtime role activation failed")
            return connection
        except Exception:
            connection.close()
            raise

    def verify_schema(self) -> bool:
        """Fail closed unless both tenant registry tables exist."""
        import psycopg

        with self._connect(psycopg) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT
                         to_regclass('public.jas_si_tenants'),
                         to_regclass('public.jas_si_api_keys')"""
                )
                row = cursor.fetchone()
                return bool(row and row[0] and row[1])

    def verify_api_key_auth_boundary(self) -> bool:
        """Fail closed unless bearer authentication is database-owned and isolated."""
        import psycopg

        with self._connect(psycopg) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                     p.prosecdef,
                     p.proconfig,
                     owner.rolname,
                     has_function_privilege('jas_si_runtime', p.oid, 'EXECUTE'),
                     EXISTS (
                         SELECT 1 FROM pg_catalog.aclexplode(
                             COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
                         ) acl
                         WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
                     ),
                     owner.rolcanlogin,
                     owner.rolsuper,
                     owner.rolcreatedb,
                     owner.rolcreaterole,
                     owner.rolreplication,
                     owner.rolbypassrls,
                     owner.rolinherit,
                     EXISTS (
                         SELECT 1 FROM pg_catalog.pg_auth_members membership
                         JOIN pg_catalog.pg_roles platform_member ON platform_member.oid=membership.member
                         JOIN pg_catalog.pg_roles membership_grantor ON membership_grantor.oid=membership.grantor
                         WHERE membership.member=owner.oid OR (membership.roleid=owner.oid AND NOT (
                             ((platform_member.rolname='neondb_owner' AND NOT membership.admin_option
                             AND NOT membership.inherit_option AND membership.set_option) OR (platform_member.rolname='neondb_owner' AND membership_grantor.rolname='cloud_admin'
                             AND membership.admin_option AND NOT membership.inherit_option AND NOT membership.set_option))))
                     ),
                     (
                         has_table_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'SELECT')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'INSERT')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'UPDATE')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'DELETE')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'TRUNCATE')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'REFERENCES')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'TRIGGER')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'SELECT')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'INSERT')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'UPDATE')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_api_keys', 'REFERENCES')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_tenants', 'SELECT')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_tenants', 'INSERT')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_tenants', 'UPDATE')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_tenants', 'DELETE')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_tenants', 'TRUNCATE')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_tenants', 'REFERENCES')
                         OR has_table_privilege('jas_si_runtime', 'public.jas_si_tenants', 'TRIGGER')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_tenants', 'SELECT')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_tenants', 'INSERT')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_tenants', 'UPDATE')
                         OR has_any_column_privilege('jas_si_runtime', 'public.jas_si_tenants', 'REFERENCES')
                     )
                   FROM pg_catalog.pg_proc p
                   JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                   JOIN pg_catalog.pg_roles owner ON owner.oid=p.proowner
                   WHERE n.nspname='public'
                     AND p.proname='jas_si_api_key_authenticate'
                     AND pg_catalog.oidvectortypes(p.proargtypes)='uuid, bytea'"""
            )
            row = cursor.fetchone()

        with self._connect(psycopg) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                     pg_catalog.has_column_privilege(
                         'jas_si_api_key_auth_owner',
                         'public.jas_si_tenants',
                         'provisioning_lock_version',
                         'UPDATE'
                     ),
                     EXISTS (
                         SELECT 1 FROM pg_catalog.pg_policies
                          WHERE schemaname='public'
                            AND tablename='jas_si_tenants'
                            AND policyname='jas_si_tenants_auth_owner_lock'
                            AND cmd='UPDATE'
                            AND 'jas_si_api_key_auth_owner'=ANY(roles)
                     ),
                     pg_catalog.strpos(
                         pg_catalog.pg_get_functiondef(
                             'public.jas_si_api_key_authenticate(uuid,bytea)'::regprocedure
                         ),
                         'FOR SHARE OF t'
                     ) > 0"""
            )
            tenant_lock_row = cursor.fetchone()

        return bool(
            tenant_lock_row
            and tenant_lock_row[0] is True
            and tenant_lock_row[1] is True
            and tenant_lock_row[2] is True
            and row
            and row[0] is True
            and row[1] == ["search_path=pg_catalog"]
            and row[2] == "jas_si_api_key_auth_owner"
            and row[3] is True
            and row[4] is False
            and row[5] is False
            and row[6] is False
            and row[7] is False
            and row[8] is False
            and row[9] is False
            and row[10] is False
            and row[11] is False
            and row[12] is False
            and row[13] is False
        )

    def verify_provisioning_schema(self) -> bool:
        """Fail closed unless all tables required for atomic issuance exist."""
        import psycopg

        with self._connect(psycopg) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT
                        to_regclass('public.jas_si_tenants'),
                        to_regclass('public.jas_si_api_keys'),
                        to_regclass('public.jas_si_api_key_provisioning_runs'),
                        to_regclass('public.jas_si_audit_events'),
                        to_regclass('public.jas_si_audit_chain_state')
                    """
                )
                row = cursor.fetchone()
                return bool(row and all(row))

    def verify_audit_writer_boundary(self) -> bool:
        """Require one database-owned append boundary and no direct app-role mutation."""
        import psycopg

        with self._connect(psycopg) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                     p.prosecdef,
                     p.proconfig,
                     owner.rolname,
                     owner.rolcanlogin,
                     owner.rolsuper,
                     owner.rolcreatedb,
                     owner.rolcreaterole,
                     owner.rolreplication,
                     owner.rolbypassrls,
                     owner.rolinherit,
                     has_function_privilege('jas_si_runtime',p.oid,'EXECUTE'),
                     has_function_privilege('jas_si_provisioner',p.oid,'EXECUTE'),
                     EXISTS (
                         SELECT 1 FROM pg_catalog.aclexplode(
                             COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                         ) acl
                         WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
                     ),
                     (
                         SELECT pg_catalog.bool_or(
                             has_table_privilege(r.rolname,t.table_name,'INSERT')
                             OR has_table_privilege(r.rolname,t.table_name,'UPDATE')
                             OR has_table_privilege(r.rolname,t.table_name,'DELETE')
                             OR has_table_privilege(r.rolname,t.table_name,'TRUNCATE')
                             OR has_any_column_privilege(r.rolname,t.table_name,'INSERT')
                             OR has_any_column_privilege(r.rolname,t.table_name,'UPDATE')
                         )
                         FROM pg_catalog.pg_roles r
                         CROSS JOIN (VALUES
                             ('public.jas_si_audit_chain_state'),
                             ('public.jas_si_audit_events')
                         ) AS t(table_name)
                         WHERE r.rolname IN (
                             'jas_si_runtime','jas_si_provisioner',
                             'jas_si_customer_key_owner'
                         )
                     )
                   FROM pg_catalog.pg_proc p
                   JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                   JOIN pg_catalog.pg_roles owner ON owner.oid=p.proowner
                   WHERE n.nspname='public'
                     AND p.proname='jas_si_audit_append_event'
                     AND pg_catalog.oidvectortypes(p.proargtypes)='jsonb'"""
            )
            row = cursor.fetchone()
        return bool(
            row
            and row[0] is True
            and row[1] == ["search_path=pg_catalog"]
            and row[2] == "jas_si_audit_writer_owner"
            and row[3] is False and row[4] is False and row[5] is False
            and row[6] is False and row[7] is False and row[8] is False
            and row[9] is False and row[10] is True and row[11] is True
            and row[12] is False and row[13] is False
        )

    def verify_customer_runtime_role(self) -> bool:
        """Require the dedicated non-superuser, non-BYPASSRLS customer role."""
        import psycopg

        with self._connect(psycopg) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT effective.rolname, effective.rolsuper, effective.rolbypassrls,
                          effective.rolcanlogin,
                          EXISTS (SELECT 1 FROM pg_auth_members AS membership
                                  WHERE membership.member = effective.oid) AS effective_has_memberships,
                          login.rolname, login.rolsuper, login.rolbypassrls,
                          login.rolcanlogin, login.rolinherit,
                          login.rolcreatedb, login.rolcreaterole, login.rolreplication,
                          (SELECT count(*) FROM pg_auth_members AS membership
                           WHERE membership.member = login.oid) AS login_membership_count,
                          EXISTS (SELECT 1 FROM pg_auth_members AS membership
                                  WHERE membership.member = login.oid
                                    AND membership.roleid = effective.oid
                                    AND NOT membership.admin_option
                                    AND NOT membership.inherit_option
                                    AND membership.set_option) AS login_has_only_settable_runtime_membership
                    FROM pg_roles AS effective
                    JOIN pg_roles AS login ON login.rolname = session_user
                    WHERE effective.rolname = current_user
                    """
                )
                row = cursor.fetchone()
        return bool(
            row
            and row[0] == "jas_si_customer_key_runtime"
            and row[1] is False and row[2] is False and row[3] is False and row[4] is False
            and row[5] != row[0]
            and row[6] is False and row[7] is False and row[8] is True
            and row[9] is False and row[10] is False and row[11] is False and row[12] is False
            and row[13] == 1 and row[14] is True
        )

    def _verify_direct_table_isolation(self, protected: list[str]) -> bool:
        import psycopg

        privileges = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
        tables = [table for table in protected for _ in privileges]
        grants = [privilege for _ in protected for privilege in privileges]
        with self._connect(psycopg) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                     COALESCE(pg_catalog.bool_and(pg_catalog.to_regclass(t) IS NOT NULL), false),
                     COALESCE(pg_catalog.bool_or(
                       has_table_privilege(current_user, pg_catalog.to_regclass(t), p)
                       OR (p = ANY(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']::text[])
                           AND has_any_column_privilege(current_user, pg_catalog.to_regclass(t), p))
                     ), false)
                   FROM ROWS FROM (pg_catalog.unnest(%s::text[]), pg_catalog.unnest(%s::text[])) AS x(t,p)""",
                (tables, grants),
            )
            row = cursor.fetchone()
        return bool(row and row[0] and not row[1])

    def verify_customer_audit_isolation(self) -> bool:
        """Fail closed if the role can directly access global audit or customer identity tables."""
        return self._verify_direct_table_isolation([
            "public.jas_si_audit_events",
            "public.jas_si_audit_chain_state",
            "public.jas_si_customer_sessions",
            "public.jas_si_customer_auth_tokens",
            "public.jas_si_customer_accounts",
        ])

    def verify_customer_key_table_isolation(self) -> bool:
        """Require no direct access to any tenant, key, provisioning, audit, or identity table."""
        return self._verify_direct_table_isolation([
            "public.jas_si_tenants",
            "public.jas_si_api_keys",
            "public.jas_si_api_key_provisioning_runs",
            "public.jas_si_audit_events",
            "public.jas_si_audit_chain_state",
            "public.jas_si_customer_sessions",
            "public.jas_si_customer_auth_tokens",
            "public.jas_si_customer_accounts",
        ])

    def verify_customer_key_routines(self) -> bool:
        """Require the session-bound database-owned customer key routines."""
        import psycopg

        expected = {
            "customer_api_key_list": "bytea",
            "customer_api_key_issue": "bytea, uuid, text, text, bytea, smallint, text[], text, text",
            "customer_api_key_revoke": "bytea, uuid, text",
        }
        with self._connect(psycopg) as connection, connection.cursor() as cursor:
            for name, signature in expected.items():
                cursor.execute(
                    """SELECT p.prosecdef, p.proconfig,
                              owner.rolname,
                              has_function_privilege(current_user,p.oid,'EXECUTE'),
                              EXISTS (
                                SELECT 1 FROM pg_catalog.aclexplode(
                                  COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                                ) a
                                WHERE a.grantee=0 AND a.privilege_type='EXECUTE'
                              ),
                              owner.rolcanlogin, owner.rolsuper, owner.rolcreatedb,
                              owner.rolcreaterole, owner.rolreplication,
                              owner.rolbypassrls, owner.rolinherit,
                              EXISTS (
                                SELECT 1 FROM pg_catalog.pg_auth_members membership
                                 JOIN pg_catalog.pg_roles platform_member ON platform_member.oid=membership.member
                                 JOIN pg_catalog.pg_roles membership_grantor ON membership_grantor.oid=membership.grantor
                                 WHERE membership.member=owner.oid OR (membership.roleid=owner.oid AND NOT (
                                     (platform_member.rolname='neondb_owner' AND NOT membership.admin_option
                                      AND NOT membership.inherit_option AND membership.set_option)
                                     OR (platform_member.rolname='neondb_owner' AND membership_grantor.rolname='cloud_admin'
                                      AND membership.admin_option AND NOT membership.inherit_option AND NOT membership.set_option)))
                              )
                       FROM pg_catalog.pg_proc p
                       JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                       JOIN pg_catalog.pg_roles owner ON owner.oid=p.proowner
                       WHERE n.nspname='public' AND p.proname=%s
                         AND pg_catalog.oidvectortypes(p.proargtypes)=%s""",
                    (name, signature),
                )
                row = cursor.fetchone()
                if (
                    not row or row[0] is not True
                    or row[1] != ["search_path=pg_catalog"]
                    or row[2] != "jas_si_customer_key_owner"
                    or row[3] is not True or row[4] is True
                    or row[5] is not False or row[6] is not False
                    or row[7] is not False or row[8] is not False
                    or row[9] is not False or row[10] is not False
                    or row[11] is not False or row[12] is not False
                ):
                    return False
        return True

    def _require_customer_runtime_boundary(self) -> None:
        """Fail closed before customer-scoped key operations on an unsafe DB role."""
        if not self.verify_customer_runtime_role():
            raise ApiKeyError("Customer database runtime role is not authorized")
        if not self.verify_customer_key_table_isolation():
            raise ApiKeyError("Customer database audit isolation is not configured; customer table isolation is incomplete")
        if not self.verify_customer_key_routines():
            raise ApiKeyError("Customer API-key database routines are not configured")

    def _enforce_customer_tenant_scope(self, tenant_scope: uuid.UUID | None) -> None:
        """Require an explicit authenticated tenant scope on the customer DB role.

        Trusted operator connections retain the compatibility API. The
        dedicated customer role must never reach a lifecycle operation without
        a transaction tenant scope, including through legacy wrappers.
        """
        import psycopg

        with self._connect(psycopg) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT current_user")
            row = cursor.fetchone()
        if row and row[0] == "jas_si_customer_key_runtime":
            if not isinstance(tenant_scope, uuid.UUID):
                raise ApiKeyError("Customer tenant scope is required")
            self._require_customer_runtime_boundary()
        elif tenant_scope is not None:
            raise ApiKeyError("Customer tenant scope requires the dedicated runtime role")

    def create_tenant(self, tenant_name: str) -> uuid.UUID:
        name = tenant_name.strip() if isinstance(tenant_name, str) else ""
        if not name or len(name) > 120:
            raise ApiKeyError("Tenant name must contain 1 to 120 characters")
        import psycopg

        tenant_id = uuid.uuid4()
        with self._connect(psycopg) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """INSERT INTO jas_si_tenants (tenant_id, tenant_name)
                       VALUES (%s, %s)""",
                    (tenant_id, name),
                )
        return tenant_id

    def issue_key(
        self,
        tenant_id: uuid.UUID,
        key_name: str,
        scopes: Iterable[str],
        created_by: str,
        expires_at: datetime | None = None,
    ) -> IssuedApiKey:
        """Compatibility wrapper; all key issuance remains atomic and audited."""
        return self.issue_key_with_audit(
            tenant_id=tenant_id,
            key_name=key_name,
            scopes=scopes,
            created_by=created_by,
            provisioning_run_id=f"compat-api:{uuid.uuid4()}",
            expires_at=expires_at,
        )

    def issue_key_with_audit(
        self,
        tenant_id: uuid.UUID,
        key_name: str,
        scopes: Iterable[str],
        created_by: str,
        provisioning_run_id: str,
        expires_at: datetime | None = None,
        tenant_scope: uuid.UUID | None = None,
    ) -> IssuedApiKey:
        """Issue a key, append its audit event, and record idempotency atomically.

        When tenant_scope is supplied, PostgreSQL RLS constrains this transaction
        to that tenant. The caller must use the dedicated customer-key role.
        """
        import re
        import psycopg
        from jas_si_agent.postgres_security_event_store import (
            PostgresSecurityEventStore,
        )

        if not isinstance(tenant_id, uuid.UUID):
            raise ApiKeyError("A valid tenant UUID is required")
        self._enforce_customer_tenant_scope(tenant_scope)
        name = key_name.strip() if isinstance(key_name, str) else ""
        creator = created_by.strip() if isinstance(created_by, str) else ""
        run_id = (
            provisioning_run_id.strip()
            if isinstance(provisioning_run_id, str)
            else ""
        )
        scope_set = frozenset(scopes)
        if not name or len(name) > 120:
            raise ApiKeyError("Key name must contain 1 to 120 characters")
        if not creator or len(creator) > 120:
            raise ApiKeyError("created_by must contain 1 to 120 characters")
        if not scope_set or not scope_set.issubset(ALLOWED_SCOPES):
            raise ApiKeyError("One or more API key scopes are invalid")
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", run_id):
            raise ApiKeyError("A valid provisioning run identifier is required")
        if expires_at is not None:
            if (
                expires_at.tzinfo is None
                or expires_at <= datetime.now(timezone.utc)
            ):
                raise ApiKeyError(
                    "Expiry must be a future timezone-aware timestamp"
                )

        if not self.verify_provisioning_schema():
            raise ApiKeyError(
                "Atomic provisioning schema is missing; apply migrations first"
            )
        key_id = uuid.uuid4()
        secret = secrets.token_bytes(KEY_SECRET_BYTES)
        token = f"{KEY_PREFIX}{key_id.hex}_{_encode_secret(secret)}"
        prefix = f"{KEY_PREFIX}{key_id.hex}"
        digest = self._api_key_digest(secret)

        try:
            with self._connect(psycopg) as connection:
                with connection.cursor() as cursor:
                    if tenant_scope is not None and tenant_scope != tenant_id:
                        raise ApiKeyError("Customer tenant scope mismatch")
                    # Bind every provisioning transaction to the requested tenant.
                    # RLS fails closed when this transaction-local context is absent.
                    cursor.execute(
                        "SELECT set_config('jas_si.tenant_id', %s, true)",
                        (str(tenant_id),),
                    )
                    cursor.execute(
                        """
                        SELECT status
                        FROM jas_si_tenants
                        WHERE tenant_id = %s
                        FOR UPDATE
                        """,
                        (tenant_id,),
                    )
                    tenant_row = cursor.fetchone()
                    if tenant_row is None or tenant_row[0] != "active":
                        raise ApiKeyError(
                            "Tenant does not exist or is not active"
                        )

                    cursor.execute(
                        """
                        INSERT INTO jas_si_api_keys
                            (key_id, tenant_id, key_name, key_prefix,
                             secret_digest, pepper_version, scopes,
                             created_by, expires_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            key_id, tenant_id, name, prefix, digest,
                            PEPPER_VERSION, sorted(scope_set), creator,
                            expires_at,
                        ),
                    )

                    cursor.execute(
                        """
                        INSERT INTO jas_si_api_key_provisioning_runs
                            (run_id, key_id, tenant_id)
                        VALUES (%s, %s, %s)
                        """,
                        (run_id, key_id, tenant_id),
                    )

                PostgresSecurityEventStore.append_in_transaction(
                    connection,
                    {
                        "event_type": "api_key_issued",
                        "tenant_id": str(tenant_id),
                        "key_id": str(key_id),
                        "key_name": name,
                        "scopes": sorted(scope_set),
                        "expires_at": (
                            expires_at.isoformat() if expires_at else None
                        ),
                        "operator_id": creator,
                        "provisioning_run_id": run_id,
                    },
                )
        except ApiKeyError:
            raise
        except Exception as exc:
            # Do not leak SQL details, connection strings, or secret material.
            raise ApiKeyError(
                "Atomic API key provisioning failed; no key was issued"
            ) from exc

        return IssuedApiKey(key_id, token, prefix, expires_at)


    def _customer_session_digest(self, token: str) -> bytes:
        if self._customer_session_pepper is None:
            raise ApiKeyError("Customer session pepper is not configured")
        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            raise ApiKeyError("Customer session is invalid")
        return hmac.new(self._customer_session_pepper, token.encode("utf-8"), hashlib.sha256).digest()


    @staticmethod
    def _preview_connection_error_category(exc: Exception) -> str:
        """Classify connection failures without logging driver error text."""
        message = str(exc).lower()
        if any(value in message for value in (
            "could not translate host", "name or service not known",
            "nodename nor servname", "temporary failure in name resolution",
            "getaddrinfo failed",
        )):
            return "dns"
        if (
            "password authentication failed" in message
            or "authentication failed" in message
            or "no password supplied" in message
        ):
            return "authentication"
        if any(value in message for value in ("ssl", "tls", "certificate", "cert verify")):
            return "tls"
        if "timeout" in message or "timed out" in message:
            return "timeout"
        return "connection"

    def preview_neon_branch_id(self) -> str:
        """Return the live Neon branch ID from this exact DSN; never expose DSN data."""
        import psycopg
        try:
            with psycopg.connect(self._dsn, connect_timeout=15) as connection:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT current_setting('neon.branch_id', true)")
                    row = cursor.fetchone()
            branch_id = row[0] if row else None
            if not isinstance(branch_id, str) or not re.fullmatch(r"br-[a-z0-9-]{8,64}", branch_id):
                raise ApiKeyError("Live Neon branch identity is unavailable")
            return branch_id
        except ApiKeyError:
            raise
        except Exception:
            raise ApiKeyError("Live Neon branch identity probe failed") from None

    def preview_connection_probe(self) -> bool:
        """Run a read-only SELECT 1 using this exact DSN, without SET ROLE.

        The API exposes this only after customer-session authentication and only
        in Preview. One retry is permitted for connection establishment failures;
        SQL execution failures are never retried.
        """
        import psycopg
        from psycopg.conninfo import conninfo_to_dict

        try:
            info = conninfo_to_dict(self._dsn)
        except Exception:
            info = {}

        def digest(value: object) -> str:
            if not value:
                return "unavailable"
            return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:8]

        database = str(info.get("dbname") or info.get("database") or "")
        database_safe = database if re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", database) else "unavailable"
        sslmode = str(info.get("sslmode") or "libpq_default")
        if sslmode not in {"disable", "allow", "prefer", "require", "verify-ca", "verify-full", "libpq_default"}:
            sslmode = "custom"
        metadata = {
            "driver": getattr(psycopg, "__version__", "unknown"),
            "sslmode": sslmode,
            "host_sha256": digest(info.get("host")),
            "database": database_safe,
            "username_sha256": digest(info.get("user")),
        }

        for attempt in (1, 2):
            started = time.monotonic()
            try:
                connection = psycopg.connect(self._dsn, connect_timeout=15)
            except psycopg.OperationalError as exc:
                elapsed_ms = round((time.monotonic() - started) * 1000)
                category = self._preview_connection_error_category(exc)
                if attempt == 1 and category != "authentication":
                    continue
                logger.warning(
                    "customer_api_key_preview_connection_probe stage=connect status=failed "
                    "category=%s error_type=%s sqlstate=%s attempt=%s connect_ms=%s "
                    "driver=%s sslmode=%s host_sha256=%s database=%s username_sha256=%s",
                    category, type(exc).__name__, getattr(exc, "sqlstate", None),
                    attempt, elapsed_ms, metadata["driver"], metadata["sslmode"],
                    metadata["host_sha256"], metadata["database"], metadata["username_sha256"],
                )
                raise ApiKeyError("Preview database connection probe failed") from exc
            except Exception as exc:
                elapsed_ms = round((time.monotonic() - started) * 1000)
                logger.warning(
                    "customer_api_key_preview_connection_probe stage=connect status=failed "
                    "category=configuration error_type=%s sqlstate=%s attempt=%s connect_ms=%s "
                    "driver=%s sslmode=%s host_sha256=%s database=%s username_sha256=%s",
                    type(exc).__name__, getattr(exc, "sqlstate", None), attempt,
                    elapsed_ms, metadata["driver"], metadata["sslmode"],
                    metadata["host_sha256"], metadata["database"], metadata["username_sha256"],
                )
                raise ApiKeyError("Preview database connection probe failed") from exc

            connect_ms = round((time.monotonic() - started) * 1000)
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT 1")
                    row = cursor.fetchone()
                if not row or row[0] != 1:
                    raise RuntimeError("SELECT 1 returned an unexpected result")
            except Exception as exc:
                logger.warning(
                    "customer_api_key_preview_connection_probe stage=select_1 status=failed "
                    "error_type=%s sqlstate=%s connect_ms=%s driver=%s sslmode=%s "
                    "host_sha256=%s database=%s username_sha256=%s",
                    type(exc).__name__, getattr(exc, "sqlstate", None), connect_ms,
                    metadata["driver"], metadata["sslmode"], metadata["host_sha256"],
                    metadata["database"], metadata["username_sha256"],
                )
                raise ApiKeyError("Preview database connection probe failed") from exc
            finally:
                connection.close()

            logger.info(
                "customer_api_key_preview_connection_probe stage=connect status=pass "
                "probe=select_1 connect_ms=%s driver=%s sslmode=%s host_sha256=%s "
                "database=%s username_sha256=%s",
                connect_ms, metadata["driver"], metadata["sslmode"],
                metadata["host_sha256"], metadata["database"], metadata["username_sha256"],
            )
            return True

        raise ApiKeyError("Preview database connection probe failed")

    def customer_list_keys(self, session_token: str) -> list[dict]:
        """List keys only after PostgreSQL independently authenticates the session."""
        stage = "import_psycopg"
        try:
            import psycopg

            # Keep diagnostics deliberately metadata-only: never log the
            # session token, pepper, DSN, SQL parameters, or exception message.
            stage = "runtime_boundary"
            self._require_customer_runtime_boundary()
            stage = "session_digest"
            digest = self._customer_session_digest(session_token)
            stage = "database_list"
            with self._connect(psycopg) as connection, connection.cursor() as cursor:
                cursor.execute("SELECT * FROM public.customer_api_key_list(%s)", (digest,))
                rows = cursor.fetchall()
            stage = "serialize_rows"
            return [
                {
                    "key_id": str(r[0]), "key_name": r[1], "key_prefix": r[2],
                    "scopes": list(r[3]), "status": r[4],
                    "created_at": r[5].isoformat(),
                    "expires_at": r[6].isoformat() if r[6] else None,
                    "last_used_at": r[7].isoformat() if r[7] else None,
                    "revoked_at": r[8].isoformat() if r[8] else None,
                } for r in rows
            ]
        except ApiKeyError as exc:
            root = exc.__cause__ or exc
            reason = exc.args[0] if exc.args and isinstance(exc.args[0], str) else None
            logger.warning(
                "customer_api_key_list_failed stage=%s error_type=%s sqlstate=%s reason=%s",
                stage, type(root).__name__, getattr(root, "sqlstate", None), reason,
            )
            raise
        except Exception as exc:
            logger.warning(
                "customer_api_key_list_failed stage=%s error_type=%s sqlstate=%s",
                stage, type(exc).__name__, getattr(exc, "sqlstate", None),
            )
            raise ApiKeyError("Unable to list customer API keys") from exc

    def customer_issue_key(self, session_token: str, key_name: str, scopes: Iterable[str], expires_at: datetime | None = None) -> IssuedApiKey:
        """Issue a key; tenant and account are derived from the live DB session."""
        stage = "import_psycopg"
        try:
            import psycopg

            stage = "runtime_boundary"
            self._require_customer_runtime_boundary()
            stage = "session_digest"
            session_digest = self._customer_session_digest(session_token)
            stage = "validate_request"
            name = key_name.strip() if isinstance(key_name, str) else ""
            scope_list = list(scopes)
            scope_set = frozenset(scope_list)
            if not name or len(name) > 120:
                raise ApiKeyError("Key name must contain 1 to 120 characters")
            if not scope_set or not scope_set.issubset(ALLOWED_SCOPES) or len(scope_set) != len(scope_list):
                raise ApiKeyError("One or more API key scopes are invalid")
            if expires_at is not None and (expires_at.tzinfo is None or expires_at <= datetime.now(timezone.utc) or expires_at > datetime.now(timezone.utc) + timedelta(days=365)):
                raise ApiKeyError("Expiry must be a future timezone-aware timestamp within 365 days")
            stage = "generate_key_material"
            key_id = uuid.uuid4()
            secret = secrets.token_bytes(KEY_SECRET_BYTES)
            token = f"{KEY_PREFIX}{key_id.hex}_{_encode_secret(secret)}"
            prefix = f"{KEY_PREFIX}{key_id.hex}"
            run_id = f"customer-api:{uuid.uuid4()}"
            stage = "database_issue"
            with self._connect(psycopg) as connection, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT * FROM public.customer_api_key_issue(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (session_digest,key_id,name,prefix,_digest(secret,self._pepper),PEPPER_VERSION,
                     sorted(scope_set),expires_at.isoformat() if expires_at else None,run_id),
                )
                row = cursor.fetchone()
            if row is None:
                raise ApiKeyError("Customer API key was not issued")
            stage = "serialize_result"
            return IssuedApiKey(row[0], token, row[1], row[2])
        except ApiKeyError as exc:
            root = exc.__cause__ or exc
            reason = exc.args[0] if exc.args and isinstance(exc.args[0], str) else None
            logger.warning(
                "customer_api_key_issue_failed stage=%s error_type=%s sqlstate=%s reason=%s",
                stage, type(root).__name__, getattr(root, "sqlstate", None), reason,
            )
            raise
        except Exception as exc:
            logger.warning(
                "customer_api_key_issue_failed stage=%s error_type=%s sqlstate=%s",
                stage, type(exc).__name__, getattr(exc, "sqlstate", None),
            )
            raise ApiKeyError("Customer API key could not be issued") from exc

    def customer_revoke_key(self, session_token: str, key_id: uuid.UUID) -> bool:
        """Revoke only a key belonging to the account bound to the live session."""
        import psycopg
        self._require_customer_runtime_boundary()
        if not isinstance(key_id, uuid.UUID):
            raise ApiKeyError("A valid key UUID is required")
        session_digest = self._customer_session_digest(session_token)
        try:
            with self._connect(psycopg) as connection, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT public.customer_api_key_revoke(%s,%s,%s)",
                    (session_digest,key_id,f"customer-revoke:{uuid.uuid4()}"),
                )
                row = cursor.fetchone()
            return bool(row and row[0])
        except Exception as exc:
            raise ApiKeyError("Customer API key revocation failed") from exc

    def authenticate_with_diagnostics(
        self, token: str
    ) -> tuple[AuthenticatedApiKey | None, str]:
        """Authenticate without exposing token material; return a fixed failure phase."""
        try:
            key_id, secret = parse_token(token)
        except ApiKeyError:
            return None, "malformed_token"

        import psycopg

        candidate_digest = self._api_key_digest(secret)
        try:
            with self._connect(psycopg) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT auth_key_id, auth_tenant_id, auth_tenant_name, auth_scopes "
                        "FROM public.jas_si_api_key_authenticate(%s, %s)",
                        (key_id, candidate_digest),
                    )
                    row = cursor.fetchone()
            if row is None:
                return None, "digest_or_key_state_mismatch"
            return AuthenticatedApiKey(
                key_id=row[0],
                tenant_id=row[1],
                tenant_name=row[2],
                scopes=frozenset(row[3]),
                candidate_digest=candidate_digest,
            ), "authenticated"
        except Exception as exc:
            raise ApiKeyError("API key authentication boundary is unavailable") from exc

    def authenticate(self, token: str) -> AuthenticatedApiKey | None:
        """Backward-compatible authentication API; never read key digests directly."""
        authenticated, _ = self.authenticate_with_diagnostics(token)
        return authenticated


    def list_tenant_keys(
        self,
        tenant_id: uuid.UUID,
        tenant_scope: uuid.UUID | None = None,
    ) -> list[dict]:
        """List non-secret key metadata for one tenant under PostgreSQL RLS."""
        import psycopg

        if not isinstance(tenant_id, uuid.UUID):
            raise ApiKeyError("A valid tenant UUID is required")
        if tenant_scope is not None and tenant_scope != tenant_id:
            raise ApiKeyError("Tenant scope does not match requested tenant")
        self._enforce_customer_tenant_scope(tenant_scope)
        try:
            with self._connect(psycopg) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT set_config('jas_si.tenant_id', %s, true)",
                        (str(tenant_id),),
                    )
                    cursor.execute(
                        """
                        SELECT key_id, key_name, key_prefix, scopes, status,
                               created_at, expires_at, last_used_at, revoked_at
                        FROM jas_si_api_keys
                        WHERE tenant_id = %s
                        ORDER BY created_at DESC, key_id
                        """,
                        (tenant_id,),
                    )
                    rows = cursor.fetchall()
            return [
                {
                    "key_id": str(row[0]),
                    "key_name": row[1],
                    "key_prefix": row[2],
                    "scopes": list(row[3]),
                    "status": row[4],
                    "created_at": row[5].isoformat(),
                    "expires_at": row[6].isoformat() if row[6] else None,
                    "last_used_at": row[7].isoformat() if row[7] else None,
                    "revoked_at": row[8].isoformat() if row[8] else None,
                }
                for row in rows
            ]
        except ApiKeyError:
            raise
        except Exception as exc:
            raise ApiKeyError("Unable to list customer API keys") from exc

    def revoke_key(self, key_id: uuid.UUID) -> bool:
        """Compatibility wrapper; revocation and audit are one transaction."""
        return self.revoke_key_with_audit(
            key_id=key_id,
            revoked_by="compat-api",
            revocation_run_id=f"compat-revoke:{uuid.uuid4()}",
        )

    def revoke_key_with_audit(
        self,
        key_id: uuid.UUID,
        revoked_by: str,
        revocation_run_id: str,
        tenant_scope: uuid.UUID | None = None,
    ) -> bool:
        """Revoke a key and append its audit event atomically.

        When tenant_scope is supplied, PostgreSQL RLS and the explicit predicate
        restrict the operation to the authenticated customer's tenant.
        """
        import re
        import psycopg
        from jas_si_agent.postgres_security_event_store import (
            PostgresSecurityEventStore,
        )

        if not isinstance(key_id, uuid.UUID):
            raise ApiKeyError("A valid key UUID is required")
        self._enforce_customer_tenant_scope(tenant_scope)
        operator = revoked_by.strip() if isinstance(revoked_by, str) else ""
        run_id = (
            revocation_run_id.strip()
            if isinstance(revocation_run_id, str)
            else ""
        )
        if not operator or len(operator) > 120:
            raise ApiKeyError("revoked_by must contain 1 to 120 characters")
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", run_id):
            raise ApiKeyError("A valid revocation run identifier is required")
        if not self.verify_provisioning_schema():
            raise ApiKeyError(
                "Atomic provisioning schema is missing; revocation stopped"
            )

        try:
            with self._connect(psycopg) as connection:
                with connection.cursor() as cursor:
                    if tenant_scope is not None:
                        cursor.execute(
                            "SELECT set_config('jas_si.tenant_id', %s, true)",
                            (str(tenant_scope),),
                        )
                    cursor.execute(
                        """
                        UPDATE jas_si_api_keys
                        SET status = 'revoked', revoked_at = NOW()
                        WHERE key_id = %s AND status = 'active'
                          AND (%s::uuid IS NULL OR tenant_id = %s)
                        RETURNING tenant_id
                        """,
                        (key_id, tenant_scope, tenant_scope),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        return False
                    tenant_id = row[0]

                PostgresSecurityEventStore.append_in_transaction(
                    connection,
                    {
                        "event_type": "api_key_revoked",
                        "tenant_id": str(tenant_id),
                        "key_id": str(key_id),
                        "operator_id": operator,
                        "revocation_run_id": run_id,
                    },
                )
            return True
        except ApiKeyError:
            raise
        except Exception as exc:
            raise ApiKeyError(
                "Atomic API key revocation failed; state was not changed"
            ) from exc
