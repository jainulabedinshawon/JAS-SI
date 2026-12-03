"""Unit tests for customer identity normalization and token handling."""
from __future__ import annotations

import unittest
from unittest.mock import patch

import psycopg
from datetime import timedelta

from jas_si_agent.customer_identity import (
    CustomerIdentityError,
    PostgresCustomerIdentityStore,
    normalize_email,
    normalize_organization_name,
)


class TestCustomerIdentityPrimitives(unittest.TestCase):
    def test_email_is_normalized(self):
        self.assertEqual(normalize_email("  USER@Example.Test "), "user@example.test")

    def test_invalid_email_is_rejected(self):
        for value in ("", "missing-at.example.test", "two@@example.test", "a" * 255):
            with self.subTest(value=value):
                with self.assertRaises(CustomerIdentityError):
                    normalize_email(value)

    def test_organization_name_is_trimmed_and_collapsed(self):
        self.assertEqual(
            normalize_organization_name("  Example   Research   Lab "),
            "Example Research Lab",
        )

    def test_invalid_organization_name_is_rejected(self):
        for value in ("", "   ", "x" * 161):
            with self.subTest(value=value):
                with self.assertRaises(CustomerIdentityError):
                    normalize_organization_name(value)

    def test_token_digest_is_keyed_and_never_raw(self):
        store = PostgresCustomerIdentityStore(
            "postgresql://unused", b"customer-identity-test-pepper-32-bytes-minimum"
        )
        token = "one-time-token-value-that-is-long-enough"
        digest = store._digest(token)
        self.assertEqual(len(digest), 32)
        self.assertNotEqual(digest, token.encode("utf-8"))
        self.assertEqual(digest, store._digest(token))

    def test_database_failures_do_not_escape_link_issuance_boundary(self):
        store = PostgresCustomerIdentityStore(
            "postgresql://unused", b"customer-identity-test-pepper-32-bytes-minimum"
        )
        with patch("psycopg.connect", side_effect=RuntimeError("database unavailable")):
            with self.assertRaises(CustomerIdentityError):
                store.issue_login_link("user@example.test")
            with self.assertRaises(CustomerIdentityError):
                store.issue_verification_link("user@example.test")

    def test_rejects_short_pepper_and_nonpositive_ttl(self):
        with self.assertRaises(CustomerIdentityError):
            PostgresCustomerIdentityStore("postgresql://unused", b"short")
        with self.assertRaises(CustomerIdentityError):
            PostgresCustomerIdentityStore(
                "postgresql://unused",
                b"customer-identity-test-pepper-32-bytes-minimum",
                session_ttl=timedelta(seconds=0),
            )


    def test_customer_connection_activates_runtime_role_transaction_locally(self):
        class Cursor:
            def __init__(self): self.calls = []; self.last = None
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, sql): self.calls.append(sql); self.last = sql
            def fetchone(self):
                if self.last == "SELECT session_user, current_user":
                    if len(self.calls) == 1:
                        return ("jas_si_customer_identity_login", "jas_si_customer_identity_login")
                    return ("jas_si_customer_identity_login", "jas_si_customer_runtime")
                if self.last.lstrip().startswith("SELECT login.rolcanlogin"):
                    return (True,)
                return None
        class Connection:
            def __init__(self): self.cursor_instance = Cursor(); self.closed = False
            def cursor(self): return self.cursor_instance
            def close(self): self.closed = True
        connection = Connection()
        store = PostgresCustomerIdentityStore(
            "postgresql://unused", b"customer-identity-test-pepper-32-bytes-minimum"
        )
        with patch("psycopg.connect", return_value=connection):
            result = store._connect(psycopg)
        self.assertIs(result, connection)
        self.assertEqual(
            connection.cursor_instance.calls,
            ["SELECT session_user, current_user", unittest.mock.ANY,
             "SET LOCAL ROLE jas_si_customer_runtime",
             "SELECT session_user, current_user"],
        )
        self.assertFalse(connection.closed)

    def test_customer_connection_rejects_wrong_login_and_closes(self):
        class Cursor:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, sql): pass
            def fetchone(self): return ("neondb_owner", "neondb_owner")
        class Connection:
            closed = False
            def cursor(self): return Cursor()
            def close(self): self.closed = True
        connection = Connection()
        store = PostgresCustomerIdentityStore(
            "postgresql://unused", b"customer-identity-test-pepper-32-bytes-minimum"
        )
        with patch("psycopg.connect", return_value=connection):
            with self.assertRaises(CustomerIdentityError):
                store._connect(psycopg)
        self.assertTrue(connection.closed)

if __name__ == "__main__":
    unittest.main()
