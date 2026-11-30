"""Tests for authenticated GitHub webhook HTTP intake and DB identity fencing."""
from __future__ import annotations

import hashlib
import hmac
import json
import unittest
from dataclasses import replace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from jas_si_agent import api
from jas_si_agent.github_webhook_inbox import (
    GitHubWebhookInboxError,
    PostgresGitHubWebhookInbox,
)


SECRET = b"test-only-github-webhook-secret-with-32-bytes"
MAX_BODY = 196_608


class FakeInbox:
    def __init__(self, *, inserted=True, status="RECEIVED", error=None):
        self.inserted = inserted
        self.status = status
        self.error = error
        self.calls = []

    def receive(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error

        class Receipt:
            delivery_id = kwargs["delivery_id"]
            status = self.status
            attempt_count = 0
            inserted = self.inserted

        return Receipt()


class GitHubWebhookHTTPIngressTests(unittest.TestCase):
    def setUp(self):
        self.original_inbox = getattr(api.app.state, "github_webhook_inbox", None)
        self.had_inbox = hasattr(api.app.state, "github_webhook_inbox")
        self.inbox = FakeInbox()
        api.app.state.github_webhook_inbox = self.inbox
        self.settings_patch = patch.object(
            api,
            "settings",
            replace(
                api.settings,
                github_webhook_secret=SECRET,
                github_webhook_database_url=None,
            ),
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)
        self.client = TestClient(api.app)

    def tearDown(self):
        if self.had_inbox:
            api.app.state.github_webhook_inbox = self.original_inbox
        elif hasattr(api.app.state, "github_webhook_inbox"):
            delattr(api.app.state, "github_webhook_inbox")

    def _send(self, body=None, *, signature=None, delivery="delivery-001", event="installation"):
        body = body or json.dumps(
            {
                "action": "created",
                "installation": {
                    "id": 183349938,
                    "account": {"login": "untrusted"},
                },
                "repositories": [{"full_name": "untrusted/repository"}],
                "tenant_id": "untrusted-tenant",
            },
            separators=(",", ":"),
        ).encode()
        digest = hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        headers = {
            "X-GitHub-Delivery": delivery,
            "X-GitHub-Event": event,
            "X-Hub-Signature-256": signature or "sha256=" + digest,
            "Content-Type": "application/json",
        }
        return self.client.post("/webhooks/github", content=body, headers=headers)

    def test_valid_event_is_durably_received_without_tenant_inference(self):
        response = self._send()
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["delivery_id"], "delivery-001")
        self.assertFalse(response.json()["duplicate"])
        self.assertEqual(len(self.inbox.calls), 1)
        self.assertEqual(self.inbox.calls[0]["payload"]["tenant_id"], "untrusted-tenant")
        self.assertNotIn("tenant_id", self.inbox.calls[0])
        self.assertEqual(len(self.inbox.calls[0]["raw_body_sha256"]), 32)

    def test_duplicate_delivery_is_acknowledged_without_claiming_new_insert(self):
        self.inbox = FakeInbox(inserted=False, status="PROCESSED")
        api.app.state.github_webhook_inbox = self.inbox
        response = self._send()
        self.assertEqual(response.status_code, 202)
        self.assertTrue(response.json()["duplicate"])
        self.assertEqual(response.json()["state"], "PROCESSED")

    def test_invalid_signature_never_reaches_persistence(self):
        response = self._send(signature="sha256=" + ("0" * 64))
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.inbox.calls, [])

    def test_unsupported_event_never_reaches_persistence(self):
        response = self._send(event="push")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.inbox.calls, [])

    def test_oversized_body_is_rejected_before_persistence(self):
        response = self._send(body=b"x" * (MAX_BODY + 1))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.inbox.calls, [])

    def test_missing_secret_fails_closed(self):
        with patch.object(
            api,
            "settings",
            replace(api.settings, github_webhook_secret=None),
        ):
            response = self._send()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.inbox.calls, [])

    def test_database_failure_is_redacted_and_fails_closed(self):
        self.inbox.error = GitHubWebhookInboxError("private database detail")
        response = self._send()
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private database detail", response.text)


class GitHubWebhookDatabaseIdentityTests(unittest.TestCase):
    def _fake_connection(self, rows):
        cursor = MagicMock()
        cursor.__enter__.return_value = cursor
        cursor.fetchone.side_effect = rows
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.cursor.return_value = cursor
        return connection, cursor

    @patch("psycopg.conninfo.conninfo_to_dict", return_value={"user": "jas_si_github_webhook_service"})
    @patch("psycopg.connect")
    def test_service_login_assumes_only_webhook_capability_role(self, connect, _conninfo):
        connection, cursor = self._fake_connection(
            [
                ("jas_si_github_webhook_service", "jas_si_github_webhook_service"),
                ("jas_si_github_webhook_service", "jas_si_github_webhook_login", True),
                ("delivery-001", "RECEIVED", 0, True),
            ]
        )
        connect.return_value = connection
        inbox = PostgresGitHubWebhookInbox(
            "postgresql://jas_si_github_webhook_service:secret@example/db"
        )
        receipt = inbox.receive(
            delivery_id="delivery-001",
            event_name="installation",
            action="created",
            installation_id=183349938,
            raw_body_sha256=b"x" * 32,
            payload={"action": "created", "installation": {"id": 183349938}},
        )
        self.assertTrue(receipt.inserted)
        statements = [call.args[0] for call in cursor.execute.call_args_list]
        self.assertIn("SET ROLE jas_si_github_webhook_login", statements)
        self.assertFalse(any("SET ROLE jas_si_runtime" in statement for statement in statements))

    @patch("psycopg.conninfo.conninfo_to_dict", return_value={"user": "jas_si_github_webhook_login"})
    @patch("psycopg.connect")
    def test_existing_dedicated_login_does_not_switch_to_runtime_role(self, connect, _conninfo):
        connection, cursor = self._fake_connection(
            [
                ("jas_si_github_webhook_login", "jas_si_github_webhook_login"),
                ("jas_si_github_webhook_login", "jas_si_github_webhook_login", True),
                ("delivery-002", "RECEIVED", 0, True),
            ]
        )
        connect.return_value = connection
        inbox = PostgresGitHubWebhookInbox(
            "postgresql://jas_si_github_webhook_login:secret@example/db"
        )
        inbox.receive(
            delivery_id="delivery-002",
            event_name="installation",
            action="created",
            installation_id=183349938,
            raw_body_sha256=b"y" * 32,
            payload={"action": "created", "installation": {"id": 183349938}},
        )
        statements = [call.args[0] for call in cursor.execute.call_args_list]
        self.assertFalse(any("SET ROLE jas_si_runtime" in statement for statement in statements))
        self.assertFalse(any("SET ROLE jas_si_github_webhook_login" in statement for statement in statements))

    @patch("psycopg.conninfo.conninfo_to_dict", return_value={"user": "jas_si_github_webhook_service"})
    @patch("psycopg.connect")
    def test_session_identity_mismatch_fails_before_receipt(self, connect, _conninfo):
        connection, cursor = self._fake_connection(
            [("unexpected_login", "unexpected_login")]
        )
        connect.return_value = connection
        inbox = PostgresGitHubWebhookInbox(
            "postgresql://jas_si_github_webhook_service:secret@example/db"
        )
        with self.assertRaises(GitHubWebhookInboxError):
            inbox.receive(
                delivery_id="delivery-003",
                event_name="installation",
                action="created",
                installation_id=183349938,
                raw_body_sha256=b"z" * 32,
                payload={"action": "created", "installation": {"id": 183349938}},
            )
        statements = [call.args[0] for call in cursor.execute.call_args_list]
        self.assertFalse(any("jas_si_github_webhook_receive" in statement for statement in statements))


if __name__ == "__main__":
    unittest.main(verbosity=2)
