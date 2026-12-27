from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from jas_si_agent.api_key_registry import (
    ApiKeyError,
    KEY_PREFIX,
    _digest,
    parse_token,
)


class TestApiKeyPrimitives(unittest.TestCase):
    def test_agent_task_scopes_are_allowed_for_customer_keys(self):
        from jas_si_agent.api_key_registry import ALLOWED_SCOPES
        self.assertIn("agent:tasks:read", ALLOWED_SCOPES)
        self.assertIn("agent:tasks:write", ALLOWED_SCOPES)

    def test_token_round_trip(self):
        secret = bytes(range(32))
        import uuid
        key_id = uuid.uuid4()
        token = f"{KEY_PREFIX}{key_id.hex}_{base64.urlsafe_b64encode(secret).decode().rstrip('=')}"
        parsed_id, parsed_secret = parse_token(token)
        self.assertEqual(parsed_id, key_id)
        self.assertEqual(parsed_secret, secret)

    def test_noncanonical_base64url_secret_encoding_is_rejected(self):
        import uuid

        secret = bytes(range(32))
        encoded = base64.urlsafe_b64encode(secret).decode().rstrip("=")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last = alphabet.index(encoded[-1])
        alias = encoded[:-1] + alphabet[last ^ 1]
        token = f"{KEY_PREFIX}{uuid.uuid4().hex}_{alias}"
        with self.assertRaises(ApiKeyError):
            parse_token(token)

    def test_digest_is_keyed_and_stable(self):
        secret = b"s" * 32
        pepper = b"p" * 32
        self.assertEqual(_digest(secret, pepper), _digest(secret, pepper))
        self.assertNotEqual(_digest(secret, pepper), _digest(secret, b"q" * 32))

    def test_issue_and_auth_share_one_deterministic_api_key_digest_helper(self):
        from jas_si_agent.api_key_registry import PEPPER_VERSION, PostgresApiKeyRegistry
        secret = bytes(range(32))
        pepper = b"p" * 32
        registry = PostgresApiKeyRegistry("postgresql://unused", pepper)
        expected = _digest(secret, pepper)
        self.assertEqual(registry._api_key_digest(secret), expected)
        self.assertEqual(PEPPER_VERSION, 1)

    def test_short_pepper_rejected(self):
        with self.assertRaises(ApiKeyError):
            _digest(b"s" * 32, b"short")

    def test_malformed_token_rejected(self):
        for token in ("", "wrong", f"{KEY_PREFIX}bad_secret", f"{KEY_PREFIX}{'a'*32}_short"):
            with self.subTest(token=token):
                with self.assertRaises(ApiKeyError):
                    parse_token(token)

    def test_authentication_diagnostics_distinguish_malformed_token_without_database_access(self):
        from jas_si_agent.api_key_registry import PostgresApiKeyRegistry

        registry = PostgresApiKeyRegistry("postgresql://unused", b"p" * 32)
        with patch("psycopg.connect") as connect:
            authenticated, phase = registry.authenticate_with_diagnostics("not-a-valid-key")
        self.assertIsNone(authenticated)
        self.assertEqual(phase, "malformed_token")
        connect.assert_not_called()


    def test_customer_key_connection_activates_runtime_role_only_for_customer_login(self):
        from jas_si_agent.api_key_registry import PostgresApiKeyRegistry
        class Cursor:
            def __init__(self, login): self.login = login; self.calls = []; self.last = None
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, sql): self.calls.append(sql); self.last = sql
            def fetchone(self):
                if self.last == "SELECT session_user, current_user":
                    if len(self.calls) == 1: return (self.login, self.login)
                    return (self.login, "jas_si_customer_key_runtime")
                if self.last.lstrip().startswith("SELECT count(membership.roleid)"):
                    return (1, True, True) if self.login == "jas_si_customer_key_login" else (0, False, False)
                return None
        class Connection:
            def __init__(self, login): self.cursor_instance = Cursor(login); self.closed = False
            def cursor(self): return self.cursor_instance
            def close(self): self.closed = True
        registry = PostgresApiKeyRegistry(
            "postgresql://unused", b"p" * 32, customer_session_pepper=b"s" * 32
        )
        customer = Connection("jas_si_customer_key_login")
        with patch("psycopg.connect", return_value=customer):
            self.assertIs(registry._connect(__import__("psycopg")), customer)
        self.assertEqual(customer.cursor_instance.calls, [
            "SELECT session_user, current_user", unittest.mock.ANY,
            "SET LOCAL ROLE jas_si_customer_key_runtime",
            "SELECT session_user, current_user",
        ])
        operator = Connection("jas_si_provisioner")
        with patch("psycopg.connect", return_value=operator):
            self.assertIs(registry._connect(__import__("psycopg")), operator)
        self.assertEqual(operator.cursor_instance.calls, ["SELECT session_user, current_user", unittest.mock.ANY])

    def test_customer_key_connection_fails_closed_when_role_activation_is_wrong(self):
        from jas_si_agent.api_key_registry import PostgresApiKeyRegistry
        class Cursor:
            def __init__(self): self.last = None
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, sql): self.last = sql
            def fetchone(self):
                if self.last == "SELECT session_user, current_user":
                    if not getattr(self, "seen_identity", False):
                        self.seen_identity = True
                        return ("jas_si_customer_key_login", "jas_si_customer_key_login")
                    return ("jas_si_customer_key_login", "wrong_role")
                if self.last.lstrip().startswith("SELECT count(membership.roleid)"): return (1, True, True)
                return None
        class Connection:
            closed = False
            def cursor(self): return Cursor()
            def close(self): self.closed = True
        connection = Connection()
        registry = PostgresApiKeyRegistry("postgresql://unused", b"p" * 32)
        with patch("psycopg.connect", return_value=connection):
            with self.assertRaises(ApiKeyError):
                registry._connect(__import__("psycopg"))
        self.assertTrue(connection.closed)


    def test_preview_connection_probe_uses_exact_dsn_and_only_select_one(self):
        from jas_si_agent.api_key_registry import PostgresApiKeyRegistry

        class Cursor:
            def __init__(self): self.statements = []
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, sql): self.statements.append(sql)
            def fetchone(self): return (1,)

        class Connection:
            def __init__(self): self.cursor_instance = Cursor(); self.closed = False
            def cursor(self): return self.cursor_instance
            def close(self): self.closed = True

        dsn = "postgresql://probe_user:probe_password@db.example.test/neondb?sslmode=require"
        connection = Connection()
        registry = PostgresApiKeyRegistry(dsn, b"p" * 32)
        with patch("psycopg.connect", return_value=connection) as connect:
            self.assertTrue(registry.preview_connection_probe())
        connect.assert_called_once_with(dsn, connect_timeout=15)
        self.assertEqual(connection.cursor_instance.statements, ["SELECT 1"])
        self.assertTrue(connection.closed)

    def test_preview_connection_probe_retries_only_connection_failure(self):
        import psycopg
        from jas_si_agent.api_key_registry import PostgresApiKeyRegistry

        class Cursor:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, sql): self.sql = sql
            def fetchone(self): return (1,)

        class Connection:
            def __init__(self): self.closed = False
            def cursor(self): return Cursor()
            def close(self): self.closed = True

        connection = Connection()
        registry = PostgresApiKeyRegistry(
            "postgresql://probe_user:probe_password@db.example.test/neondb",
            b"p" * 32,
        )
        with patch("psycopg.connect", side_effect=[
            psycopg.OperationalError("could not translate host name private-host"),
            connection,
        ]) as connect:
            self.assertTrue(registry.preview_connection_probe())
        self.assertEqual(connect.call_count, 2)
        self.assertTrue(connection.closed)

if __name__ == "__main__":
    unittest.main()
