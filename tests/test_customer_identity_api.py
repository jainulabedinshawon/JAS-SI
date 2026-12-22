"""HTTP tests for the standalone customer onboarding and session flow."""
from __future__ import annotations

import unittest
import uuid
from dataclasses import replace
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from jas_si_agent import api
from jas_si_agent.customer_identity import CustomerAccount, CustomerLink, CustomerSession
from jas_si_agent.customer_portal import CUSTOMER_PORTAL_HTML


class FakeCustomerIdentityStore:
    def __init__(self):
        self.account = CustomerAccount(
            uuid.uuid4(), uuid.uuid4(), "user@example.test",
            "Example Organization", "active",
        )
        self.link = CustomerLink(
            self.account.account_id, self.account.email, "verify_email",
            "v" * 48, datetime.now(timezone.utc) + timedelta(hours=1),
        )
        self.login_link = CustomerLink(
            self.account.account_id, self.account.email, "login",
            "l" * 48, datetime.now(timezone.utc) + timedelta(minutes=15),
        )
        self.session = CustomerSession(
            self.account, "s" * 48,
            datetime.now(timezone.utc) + timedelta(days=7),
        )
        self.unknown_email = False
        self.revoked = False
        self.usage_observed = {}
        self.usage_calls = []

    def verify_usage_read_boundary(self):
        return True

    def usage_summary(self, session_token, since):
        self.usage_observed.update(session_token=session_token, since=since)
        if session_token != self.session.token:
            raise api.CustomerIdentityError("invalid session")
        return {
            "tenant_id": str(self.account.tenant_id),
            "since": since.isoformat(),
            "units": 7,
            "events": 4,
            "by_operation": [],
            "current_month_units": 7,
            "billing_status": "not_connected",
            "note": "Measured technical usage only. No monetary balance, invoice, or paid entitlement is inferred.",
        }

    def usage_events(self, session_token, *, limit=50, before=None, before_event_id=None):
        call = {
            "session_token": session_token, "limit": limit,
            "before": before, "before_event_id": before_event_id,
        }
        self.usage_calls.append(call)
        self.usage_observed.update(call)
        if session_token != self.session.token:
            raise api.CustomerIdentityError("invalid session")
        if (before is None) != (before_event_id is None):
            raise api.CustomerIdentityError("Both cursor fields are required together")
        if before is not None and before.tzinfo is None:
            raise api.CustomerIdentityError("Cursor timestamp must be timezone-aware")
        return {
            "items": [{
                "event_id": str(uuid.uuid4()),
                "request_id": "req-1",
                "operation": "authorization.evaluate",
                "units": 1,
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            }],
            "next_cursor": None,
        }

    def register(self, email, organization_name):
        return self.link

    def issue_verification_link(self, email):
        return self.link

    def issue_login_link(self, email):
        return None if self.unknown_email else self.login_link

    def verify_email(self, token):
        if token != self.link.token:
            raise ValueError("invalid")
        return self.account

    def consume_login_link(self, token):
        if token != self.login_link.token:
            raise ValueError("invalid")
        return self.session

    def authenticate_session(self, token):
        return self.account if token == self.session.token and not self.revoked else None

    def revoke_session(self, token):
        self.revoked = True
        return True


class FakeCustomerRateLimiter:
    def __init__(self):
        self.attempts = {}

    def check(self, client_ip, *, limit, window_seconds):
        count = self.attempts.get(client_ip, 0) + 1
        self.attempts[client_ip] = count
        return count <= limit, window_seconds


class FakeCustomerEmailSender:
    def __init__(self):
        self.sent = []

    def send_link(self, **kwargs):
        self.sent.append(kwargs)


class TestCustomerIdentityApi(unittest.TestCase):
    def setUp(self):
        # Customer-route tests exercise endpoint behavior with the explicit
        # in-process test limiter, never Preview/Production fail-closed mode.
        self.settings_patch = patch.object(
            api,
            "settings",
            replace(
                api.settings,
                environment="test",
                rate_limit_requests=1000,
                rate_limit_window_seconds=60,
            ),
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)
        self.store = FakeCustomerIdentityStore()
        self.sender = FakeCustomerEmailSender()
        self.limiter = FakeCustomerRateLimiter()
        self.limiter_patch = patch.object(api, "_get_customer_rate_limiter", return_value=self.limiter)
        self.limiter_patch.start()
        self.addCleanup(self.limiter_patch.stop)
        self.store_patch = patch.object(api, "_get_customer_identity_store", return_value=self.store)
        self.sender_patch = patch.object(api, "_get_customer_email_sender", return_value=self.sender)
        self.store_patch.start()
        self.sender_patch.start()
        self.usage_store_patch = patch.object(
            api, "_get_customer_usage_identity_store", return_value=self.store
        )
        self.usage_store_patch.start()
        self.addCleanup(self.store_patch.stop)
        self.addCleanup(self.sender_patch.stop)
        self.addCleanup(self.usage_store_patch.stop)
        self.client = TestClient(
            api.app,
            base_url="https://testserver",
            headers={"X-Forwarded-For": "203.0.113.10"},
        )

    def test_identity_store_fails_closed_when_database_privileges_are_not_isolated(self):
        # setUp patches this getter for HTTP-route tests; restore the real getter
        # so this test exercises the readiness guard itself.
        self.store_patch.stop()
        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
        unsafe_store = SimpleNamespace(
            verify_schema=lambda: True,
            verify_security_boundary=lambda: False,
        )
        configured = replace(
            api.settings,
            customer_database_url="postgresql://identity-test",
            customer_token_pepper=b"customer-identity-test-pepper-32-bytes-minimum",
        )
        with patch.object(api, "settings", configured), patch.object(
            api, "PostgresCustomerIdentityStore", return_value=unsafe_store
        ):
            with self.assertRaises(api.HTTPException) as raised:
                api._get_customer_identity_store(request)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertFalse(hasattr(request.app.state, "customer_identity_store"))

    def test_registration_sends_verification_link_without_returning_token(self):
        response = self.client.post(
            "/v1/customer/register",
            json={"email": "USER@example.test", "organization_name": "Example Organization"},
        )
        self.assertEqual(response.status_code, 202)
        self.assertNotIn(self.store.link.token, response.text)
        self.assertEqual(len(self.sender.sent), 1)
        self.assertEqual(self.sender.sent[0]["purpose"], "verify_email")

    def test_login_response_does_not_disclose_account_existence(self):
        known = self.client.post("/v1/customer/login", json={"email": "user@example.test"})
        self.store.unknown_email = True
        unknown = self.client.post("/v1/customer/login", json={"email": "unknown@example.test"})
        self.assertEqual(known.status_code, 202)
        self.assertEqual(unknown.status_code, 202)
        self.assertEqual(known.json(), unknown.json())

    def test_email_verification_and_one_time_login_set_secure_session_cookies(self):
        verified = self.client.post(
            "/v1/customer/verify-email", json={"token": self.store.link.token}
        )
        self.assertEqual(verified.status_code, 200)
        response = self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(self.store.session.token, response.text)
        self.assertIn("jassi_customer_session", response.cookies)
        self.assertIn("jassi_customer_csrf", response.cookies)
        session_cookie = response.headers.get("set-cookie", "")
        self.assertIn("httponly", session_cookie.lower())
        self.assertIn("samesite=strict", session_cookie.lower())

    def test_session_me_and_csrf_protected_logout(self):
        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        me = self.client.get("/v1/customer/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["email"], "user@example.test")
        blocked = self.client.post("/v1/customer/logout", json={})
        self.assertEqual(blocked.status_code, 403)
        csrf = self.client.cookies.get("jassi_customer_csrf")
        logout = self.client.post(
            "/v1/customer/logout",
            json={},
            headers={"X-JAS-SI-CSRF": csrf},
        )
        self.assertEqual(logout.status_code, 200)
        self.assertTrue(self.store.revoked)

    def test_customer_email_requests_have_a_dedicated_ip_rate_limit(self):
        for _ in range(api._CUSTOMER_EMAIL_LIMIT):
            response = self.client.post(
                "/v1/customer/login", json={"email": "user@example.test"}
            )
            self.assertEqual(response.status_code, 202)
        blocked = self.client.post(
            "/v1/customer/login", json={"email": "user@example.test"}
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)

    def test_customer_usage_database_boundary_fails_closed(self):
        # setUp normally stubs this helper for route tests; un-stub it here so
        # the database-boundary guard itself is actually exercised.
        self.usage_store_patch.stop()
        self.addCleanup(self.usage_store_patch.start)
        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
        unsafe_store = SimpleNamespace(verify_usage_read_boundary=lambda: False)
        with patch.object(api, "_get_customer_identity_store", return_value=unsafe_store):
            with self.assertRaises(api.HTTPException) as raised:
                api._get_customer_usage_identity_store(request)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertFalse(
            getattr(request.app.state, "customer_usage_read_boundary_store", None)
        )

    def test_customer_usage_requires_customer_session(self):
        response = self.client.get("/v1/customer/usage")
        self.assertEqual(response.status_code, 401)

    def test_customer_usage_history_requires_customer_session(self):
        with patch.object(api, "_get_customer_identity_store") as identity:
            response = self.client.get("/v1/customer/usage/events")
        self.assertEqual(response.status_code, 401)
        identity.assert_not_called()

    def test_customer_usage_is_scoped_to_authenticated_tenant_and_not_billing(self):
        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        with patch.object(api, "get_free_monthly_units", return_value=100):
            response = self.client.get("/v1/customer/usage")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.store.usage_observed["session_token"], self.store.session.token)
        self.assertNotIn("tenant_id", self.store.usage_observed)
        self.assertEqual(response.json()["quota"]["remaining_units"], 93)
        self.assertEqual(response.json()["billing_status"], "not_connected")
        self.assertIn("No monetary balance", response.json()["note"])

    def test_customer_usage_history_is_session_scoped_and_cursor_validated(self):
        self.client.post("/v1/customer/session", json={"token": self.store.login_link.token})
        response = self.client.get("/v1/customer/usage/events?limit=25")
        partial = self.client.get("/v1/customer/usage/events?before=2026-11-01T00:00:00Z")
        naive = self.client.get(
            "/v1/customer/usage/events?before=2026-11-01T00:00:00&before_event_id="+str(uuid.uuid4())
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["items"][0]["request_id"], "req-1")
        self.assertEqual(self.store.usage_observed["session_token"], self.store.session.token)
        self.assertEqual(self.store.usage_calls[0]["limit"], 25)
        self.assertEqual(partial.status_code, 422)
        self.assertEqual(naive.status_code, 422)


    def test_customer_api_key_list_requires_customer_session(self):
        with patch.object(api, "_get_customer_api_key_registry") as registry:
            response = self.client.get("/v1/customer/api-keys")
        self.assertEqual(response.status_code, 401)
        registry.assert_not_called()

    def test_inactive_customer_cannot_manage_api_keys(self):
        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        self.store.account = replace(self.store.account, status="suspended")
        with patch.object(api, "_get_customer_api_key_registry") as registry:
            response = self.client.get("/v1/customer/api-keys")
        self.assertEqual(response.status_code, 403)
        registry.assert_not_called()

    def test_customer_api_key_create_list_and_revoke_are_session_and_csrf_protected(self):
        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        csrf = self.client.cookies.get("jassi_customer_csrf")
        issued = SimpleNamespace(
            key_id=uuid.uuid4(),
            token="jassi_live_one-time-secret",
            prefix="jassi_live_prefix",
            expires_at=datetime.now(timezone.utc) + timedelta(days=90),
        )
        registry = SimpleNamespace(
            customer_list_keys=lambda session_token: [
                {"key_id": str(issued.key_id), "key_name": "test", "key_prefix": issued.prefix,
                 "scopes": ["authorization:check"], "status": "active",
                 "created_at": datetime.now(timezone.utc).isoformat(),
                 "expires_at": issued.expires_at.isoformat(), "last_used_at": None, "revoked_at": None}
            ],
            customer_issue_key=lambda session_token, key_name, scopes, expires_at: issued,
            customer_revoke_key=lambda session_token, key_id: True,
        )
        with patch.object(api, "_get_customer_api_key_registry", return_value=registry):
            denied = self.client.post(
                "/v1/customer/api-keys",
                json={"key_name": "test", "scopes": ["authorization:check"]},
            )
            self.assertEqual(denied.status_code, 403)
            created = self.client.post(
                "/v1/customer/api-keys",
                headers={"X-JAS-SI-CSRF": csrf},
                json={"key_name": "test", "scopes": ["authorization:check"]},
            )
            self.assertEqual(created.status_code, 201)
            self.assertEqual(created.headers["cache-control"], "no-store")
            self.assertEqual(created.json()["token"], issued.token)
            listed = self.client.get("/v1/customer/api-keys")
            self.assertEqual(listed.status_code, 200)
            self.assertEqual(listed.json()["count"], 1)
            revoked = self.client.post(
                f"/v1/customer/api-keys/{issued.key_id}/revoke",
                headers={"X-JAS-SI-CSRF": csrf},
            )
            self.assertEqual(revoked.status_code, 200)
            self.assertTrue(revoked.json()["revoked"])


    def test_customer_api_key_list_runs_connection_probe_only_in_preview(self):
        from unittest.mock import Mock

        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        probe = Mock()
        registry = SimpleNamespace(
            preview_connection_probe=probe,
            customer_list_keys=lambda session_token: [],
        )
        with patch.object(api, "settings", replace(api.settings, environment="preview")):
            with patch.dict("os.environ", {"VERCEL_ENV": "preview"}):
                with patch.object(api, "_get_api_rate_limiter", return_value=None):
                    with patch.object(api, "_get_customer_api_key_registry", return_value=registry):
                        response = self.client.get("/v1/customer/api-keys")
        self.assertEqual(response.status_code, 200)
        probe.assert_called_once_with()

    def test_customer_api_key_list_preserves_sanitized_registry_configuration_error(self):
        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        with patch.object(
            api,
            "_get_customer_api_key_registry",
            side_effect=api.HTTPException(
                status_code=503,
                detail="Customer API key management is not configured",
            ),
        ):
            response = self.client.get("/v1/customer/api-keys")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["detail"],
            "Customer API key management is not configured",
        )
        self.assertNotIn("DATABASE_URL", response.text)
        self.assertNotIn("PEPPER", response.text)

    def test_customer_api_key_list_sanitizes_unexpected_registry_failures(self):
        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        registry = SimpleNamespace(
            customer_list_keys=lambda session_token: (_ for _ in ()).throw(
                api.ApiKeyError("Unable to list customer API keys")
            )
        )
        with patch.object(api, "_get_customer_api_key_registry", return_value=registry):
            response = self.client.get("/v1/customer/api-keys")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["detail"],
            "Customer API keys are temporarily unavailable",
        )
        self.assertNotIn("Unable to list customer API keys", response.text)

    def test_customer_api_key_create_runs_connection_probe_only_in_preview(self):
        self.client.post("/v1/customer/session", json={"token": self.store.login_link.token})
        csrf = self.client.cookies.get("jassi_customer_csrf")
        issued = SimpleNamespace(
            key_id=uuid.uuid4(), token="jassi_live_one-time-secret",
            prefix="jassi_live_prefix",
            expires_at=datetime.now(timezone.utc) + timedelta(days=90),
        )
        probe = __import__("unittest").mock.Mock()
        registry = SimpleNamespace(
            preview_connection_probe=probe,
            customer_issue_key=lambda *args: issued,
        )
        with patch.object(api, "settings", replace(api.settings, environment="preview")):
            with patch.dict("os.environ", {"VERCEL_ENV": "preview"}):
                with patch.object(api, "_get_api_rate_limiter", return_value=None):
                    with patch.object(api, "_get_customer_api_key_registry", return_value=registry):
                        response = self.client.post(
                            "/v1/customer/api-keys",
                            headers={"X-JAS-SI-CSRF": csrf},
                            json={"key_name": "staging", "scopes": ["agent:tasks:write"]},
                        )
        self.assertEqual(response.status_code, 201)
        probe.assert_called_once_with()
        self.assertTrue(response.headers.get("X-JAS-SI-Request-ID"))

    def test_customer_api_key_create_returns_safe_request_id_and_logs_failure_phase(self):
        self.client.post("/v1/customer/session", json={"token": self.store.login_link.token})
        csrf = self.client.cookies.get("jassi_customer_csrf")
        registry = SimpleNamespace(
            customer_issue_key=lambda *args: (_ for _ in ()).throw(
                api.ApiKeyError("private DSN and secret material must not escape")
            )
        )
        with patch.object(api, "_get_customer_api_key_registry", return_value=registry):
            with patch.object(api.logger, "error") as log_error:
                response = self.client.post(
                    "/v1/customer/api-keys",
                    headers={"X-JAS-SI-CSRF": csrf},
                    json={"key_name": "diagnostic", "scopes": ["authorization:check"]},
                )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"], "Customer API key could not be created")
        self.assertTrue(response.headers.get("X-JAS-SI-Request-ID"))
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        self.assertEqual(response.headers.get("Pragma"), "no-cache")
        self.assertNotIn("private DSN", response.text)
        self.assertNotIn("secret material", response.text)
        logged = " ".join(str(call) for call in log_error.call_args_list)
        self.assertIn(response.headers["X-JAS-SI-Request-ID"], logged)
        self.assertIn("customer_api_key_creation_failure", logged)
        self.assertIn("database_issue", logged)
        self.assertNotIn("private DSN", logged)
        self.assertNotIn("secret material", logged)

    def test_customer_api_key_rejects_unapproved_scope(self):
        self.client.post(
            "/v1/customer/session", json={"token": self.store.login_link.token}
        )
        csrf = self.client.cookies.get("jassi_customer_csrf")
        with patch.object(api, "_get_customer_api_key_registry") as registry:
            response = self.client.post(
                "/v1/customer/api-keys",
                headers={"X-JAS-SI-CSRF": csrf},
                json={"key_name": "admin", "scopes": ["admin:*"]},
            )
        self.assertEqual(response.status_code, 422)
        registry.assert_not_called()

    def test_registration_email_delivery_failure_keeps_generic_response(self):
        private_error = "private SMTP diagnostic and one-time token must not escape"
        with patch.object(
            self.sender,
            "send_link",
            side_effect=api.CustomerEmailDeliveryError(private_error),
        ), patch.object(api, "_log_security_event") as log_event:
            response = self.client.post(
                "/v1/customer/register",
                json={
                    "email": "user@example.test",
                    "organization_name": "Example Organization",
                },
            )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(
            response.json(),
            {"message": "If the address is eligible, a verification link has been sent."},
        )
        self.assertNotIn(private_error, response.text)
        self.assertNotIn(self.store.link.token, response.text)
        log_event.assert_called_once()
        self.assertEqual(
            log_event.call_args.args[0], "customer_email_delivery_failed"
        )
        self.assertEqual(
            log_event.call_args.kwargs, {"reason_code": "smtp_delivery_failed"}
        )
        self.assertNotIn(private_error, repr(log_event.call_args))
        self.assertNotIn(self.store.link.token, repr(log_event.call_args))

    def test_login_email_delivery_failure_preserves_account_enumeration_protection(self):
        private_error = "private SMTP diagnostic and one-time token must not escape"
        with patch.object(
            self.sender,
            "send_link",
            side_effect=api.CustomerEmailDeliveryError(private_error),
        ), patch.object(api, "_log_security_event") as log_event:
            known = self.client.post(
                "/v1/customer/login", json={"email": "user@example.test"}
            )
            self.store.unknown_email = True
            unknown = self.client.post(
                "/v1/customer/login", json={"email": "unknown@example.test"}
            )

        self.assertEqual(known.status_code, 202)
        self.assertEqual(unknown.status_code, 202)
        self.assertEqual(known.json(), unknown.json())
        self.assertNotIn(private_error, known.text)
        self.assertNotIn(private_error, unknown.text)
        self.assertNotIn(self.store.login_link.token, known.text)
        log_event.assert_called_once()
        self.assertEqual(
            log_event.call_args.args[0], "customer_email_delivery_failed"
        )
        self.assertEqual(
            log_event.call_args.kwargs, {"reason_code": "smtp_delivery_failed"}
        )
        self.assertNotIn(private_error, repr(log_event.call_args))
        self.assertNotIn(self.store.login_link.token, repr(log_event.call_args))

    def test_customer_portal_is_served(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn("JAS-SI Customer Portal", response.text)
        self.assertIn(
            "If a link does not arrive, check your spam or junk folder",
            response.text,
        )
        self.assertIn("confirm the email address", response.text)
        self.assertIn("repeated requests may be rate-limited", response.text)
        self.assertIn('id="notice" role="status" aria-live="polite"', response.text)
        self.assertIn("plan-list", response.text)
        self.assertIn("Manual TrxID checkout is not active", response.text)
        self.assertIn("create-key", response.text)
        self.assertIn("usage-events", response.text)
        self.assertIn('id="key-scope" required', response.text)
        self.assertIn('value="" selected disabled', response.text)
        self.assertIn("Choose exactly one permission", response.text)
        self.assertIn("response.headers.get('X-Request-ID')", response.text)


    def test_vercel_preserved_client_ip_takes_precedence_over_generic_forwarded_header(self):
        request = SimpleNamespace(
            headers={
                "x-vercel-forwarded-for": "198.51.100.44",
                "x-forwarded-for": "203.0.113.99",
            },
            client=None,
        )
        self.assertEqual(api._customer_client_ip(request), "198.51.100.44")

    def test_invalid_vercel_client_ip_fails_closed_instead_of_trusting_xff(self):
        request = SimpleNamespace(
            headers={
                "x-vercel-forwarded-for": "not-an-ip",
                "x-forwarded-for": "203.0.113.99",
            },
            client=None,
        )
        with self.assertRaises(api.HTTPException) as raised:
            api._customer_client_ip(request)
        self.assertEqual(raised.exception.status_code, 503)

    def test_missing_trusted_ip_headers_fail_closed_in_preview_and_production(self):
        request = SimpleNamespace(headers={}, client=SimpleNamespace(host="10.0.0.8"))
        for environment in ("preview", "production"):
            with self.subTest(environment=environment), patch.object(
                api, "settings", replace(api.settings, environment=environment)
            ):
                with self.assertRaises(api.HTTPException) as raised:
                    api._customer_client_ip(request)
                self.assertEqual(raised.exception.status_code, 503)

    def test_local_environment_may_use_direct_peer_when_proxy_headers_are_absent(self):
        request = SimpleNamespace(headers={}, client=SimpleNamespace(host="127.0.0.1"))
        with patch.object(
            api, "settings", replace(api.settings, environment="development")
        ):
            self.assertEqual(api._customer_client_ip(request), "127.0.0.1")



    def test_shared_rate_limit_failure_fails_closed_before_sending_email(self):
        self.limiter.check = lambda *args, **kwargs: (_ for _ in ()).throw(
            RuntimeError("database unavailable")
        )
        response = self.client.post(
            "/v1/customer/login",
            json={"email": "user@example.test"},
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.sender.sent, [])


    def test_usage_boundary_cache_is_bound_to_exact_store_instance(self):
        # setUp normally stubs this helper for route tests; un-stub it here so
        # both store instances pass through the real boundary guard.
        self.usage_store_patch.stop()
        self.addCleanup(self.usage_store_patch.start)
        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
        verified_store = SimpleNamespace(verify_usage_read_boundary=lambda: True)
        unsafe_store = SimpleNamespace(verify_usage_read_boundary=lambda: False)

        with patch.object(api, "_get_customer_identity_store", return_value=verified_store):
            self.assertIs(api._get_customer_usage_identity_store(request), verified_store)

        with patch.object(api, "_get_customer_identity_store", return_value=unsafe_store):
            with self.assertRaises(api.HTTPException) as raised:
                api._get_customer_usage_identity_store(request)

        self.assertEqual(raised.exception.status_code, 503)
        self.assertIs(
            request.app.state.customer_usage_read_boundary_store,
            verified_store,
        )


    def test_customer_portal_usage_history_controls_exist(self):
        # The portal script dereferences these nodes during account bootstrap.
        # Keep the markup and script contract aligned to prevent JS startup failure.
        self.assertIn('id="usage-events"', CUSTOMER_PORTAL_HTML)
        self.assertIn('id="usage-more"', CUSTOMER_PORTAL_HTML)
        self.assertIn("document.getElementById('usage-events')", CUSTOMER_PORTAL_HTML)
        self.assertIn("document.getElementById('usage-more')", CUSTOMER_PORTAL_HTML)



if __name__ == "__main__":
    unittest.main()
