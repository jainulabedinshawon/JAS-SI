"""HTTP-boundary tests for the GitHub OAuth browser handoff."""
from __future__ import annotations

import importlib
import unittest
import uuid
from types import SimpleNamespace

from fastapi.testclient import TestClient

api = importlib.import_module("jas_si_agent.api")
from jas_si_agent.customer_identity import CustomerAccount
from jas_si_agent.github_oauth_service import ConsumedGitHubOAuthAttempt


class FakeApiRateLimiter:
    def check(self, client_ip, *, limit, window_seconds):
        return True, max(0, limit - 1), 0


class FakeCustomerStore:
    def __init__(self, account):
        self.account = account

    def authenticate_session(self, token):
        return self.account if token == "S" * 43 else None


class FakeOAuthService:
    def __init__(self, account):
        self.account = account
        self.consumed = None
        self.started = 0

    def begin(self, *, session_token, account, installation_id):
        self.started += 1
        assert session_token == "S" * 43
        assert account == self.account
        assert installation_id == 98765
        return "https://github.com/login/oauth/authorize?client_id=Iv1.example&state=" + "A" * 43

    def consume_callback(self, *, session_token, state, authorization_code):
        assert session_token == "S" * 43
        assert state == "A" * 43
        assert authorization_code == "github-authorization-code"
        self.consumed = ConsumedGitHubOAuthAttempt(
            attempt_id=uuid.uuid4(), tenant_id=self.account.tenant_id,
            account_id=self.account.account_id, installation_id=98765,
            code_verifier="V" * 43,
        )
        return self.consumed


class FakeProvider:
    def __init__(self):
        self.revoked = []

    def exchange_code(self, *, code, code_verifier, redirect_uri):
        assert code == "github-authorization-code"
        assert code_verifier == "V" * 43
        assert redirect_uri == "https://jas-si.example.test/v1/github/oauth/callback"
        return SimpleNamespace(access_token="gho_" + "T" * 36)

    def authenticated_user(self, token):
        return SimpleNamespace(github_user_id=12345, login="jas-user")

    def revoke_token(self, token):
        self.revoked.append(token.access_token)
        return True


class FakeInstallationClaimStore:
    def __init__(self):
        self.recorded = None

    def record(self, *, session_token, proof):
        assert session_token == "S" * 43
        self.recorded = proof
        return uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), "pending_reconciliation", proof.installation_id


class FakeOwnershipVerifier:
    def verify(self, *, user_access_token, installation_id):
        assert user_access_token == "gho_" + "T" * 36
        assert installation_id == 98765
        return SimpleNamespace(
            user=SimpleNamespace(user_id=12345, login="jas-user"),
            installation_id=98765, app_id=4567, account_id=7654,
            account_login="jas-org", account_type="Organization",
        )


class GitHubOAuthApiTests(unittest.TestCase):
    def setUp(self):
        self.account = CustomerAccount(
            account_id=uuid.uuid4(), tenant_id=uuid.uuid4(),
            email="customer@example.test", organization_name="Customer Org",
            status="active",
        )
        self.old_settings = api.settings
        self.settings = SimpleNamespace(
            environment="test",
            database_url=None,
            api_rate_limit_pepper=None,
            rate_limit_requests=60,
            rate_limit_window_seconds=60,
            customer_database_url="postgresql://not-used",
            customer_token_pepper=b"P" * 32,
            github_oauth_client_id="Iv1.example",
            github_oauth_client_secret="secret-" + "S" * 32,
            github_oauth_redirect_uri="https://jas-si.example.test/v1/github/oauth/callback",
            github_oauth_encryption_keyring={"test-v1": b"K" * 32},
            github_oauth_active_key_version="test-v1",
            github_app_id=4567,
        )
        api.settings = self.settings
        self.state_names = (
            "customer_identity_store", "github_oauth_service",
            "github_oauth_provider", "github_installation_ownership_verifier",
            "api_rate_limiter", "github_installation_claim_store",
        )
        self.old_state = {name: getattr(api.app.state, name, None) for name in self.state_names}
        api.app.state.customer_identity_store = FakeCustomerStore(self.account)
        api.app.state.api_rate_limiter = FakeApiRateLimiter()
        api.app.state.github_oauth_service = FakeOAuthService(self.account)
        api.app.state.github_oauth_provider = FakeProvider()
        api.app.state.github_installation_ownership_verifier = FakeOwnershipVerifier()
        api.app.state.github_installation_claim_store = FakeInstallationClaimStore()
        self.old_identity_helper = api._get_customer_identity_store
        self.old_session_helper = api._require_customer_session
        self.old_oauth_components = api._get_github_oauth_components
        api._get_customer_identity_store = lambda request: api.app.state.customer_identity_store
        api._require_customer_session = lambda request: self.account
        api._get_github_oauth_components = lambda request: (
            api.app.state.github_oauth_service,
            api.app.state.github_oauth_provider,
            api.app.state.github_installation_ownership_verifier,
        )
        self.client = TestClient(api.app, base_url="https://jas-si.example.test")
        self.client.cookies.set("jassi_customer_session", "S" * 43, path="/")
        self.client.cookies.set("jassi_customer_csrf", "C" * 43, path="/")

    def tearDown(self):
        self.client.close()
        api.settings = self.old_settings
        api._get_customer_identity_store = self.old_identity_helper
        api._require_customer_session = self.old_session_helper
        api._get_github_oauth_components = self.old_oauth_components
        for name, value in self.old_state.items():
            if value is None:
                try:
                    delattr(api.app.state, name)
                except AttributeError:
                    pass
            else:
                setattr(api.app.state, name, value)

    def test_start_requires_csrf_and_sets_short_lived_lax_state_cookie(self):
        denied = self.client.post("/v1/customer/github/oauth/start", json={"installation_id": 98765})
        self.assertEqual(denied.status_code, 403, denied.text)
        response = self.client.post(
            "/v1/customer/github/oauth/start",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={"installation_id": 98765},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["expires_in"], 300)
        cookie = response.headers["set-cookie"].lower()
        self.assertIn("jassi_github_oauth_state=", cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=lax", cookie)
        self.assertIn("path=/v1/github/oauth/callback", cookie)
        self.assertIn("max-age=300", cookie)

    def test_callback_page_validates_state_and_hides_code_from_history(self):
        started = self.client.post(
            "/v1/customer/github/oauth/start",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={"installation_id": 98765},
        )
        self.assertEqual(started.status_code, 200, started.text)
        response = self.client.get(
            "/v1/github/oauth/callback?state=" + "A" * 43
            + "&code=github-authorization-code"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("history.replaceState", response.text)
        self.assertIn("nonce-", response.headers["content-security-policy"])
        self.assertEqual(response.headers["referrer-policy"], "no-referrer")
        self.assertIn("no-store", response.headers["cache-control"])

    def test_callback_page_rejects_duplicate_state(self):
        started = self.client.post(
            "/v1/customer/github/oauth/start",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={"installation_id": 98765},
        )
        self.assertEqual(started.status_code, 200)
        response = self.client.get(
            "/v1/github/oauth/callback?state=" + "A" * 43
            + "&state=" + "A" * 43
            + "&code=github-authorization-code"
        )
        self.assertEqual(response.status_code, 400, response.text)

    def test_callback_completes_user_and_installation_ownership_but_not_activation(self):
        started = self.client.post(
            "/v1/customer/github/oauth/start",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={"installation_id": 98765},
        )
        self.assertEqual(started.status_code, 200)
        page = self.client.get(
            "/v1/github/oauth/callback?state=" + "A" * 43
            + "&code=github-authorization-code"
        )
        self.assertEqual(page.status_code, 200)
        response = self.client.post(
            "/v1/github/oauth/callback/complete",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={
                "state": "A" * 43,
                "code": "github-authorization-code",
            },
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["status"], "ownership_proof_verified_pending_reconciliation")
        self.assertTrue(body["reconciliation_required"])
        self.assertEqual(body["persistence"], "recorded")
        self.assertEqual(body["claim_status"], "pending_reconciliation")
        self.assertEqual(body["claim_id"], "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        self.assertEqual(
            api.app.state.github_installation_claim_store.recorded.installation_id, 98765
        )
        self.assertEqual(body["activation"], "not_performed")
        self.assertEqual(api.app.state.github_oauth_provider.revoked, ["gho_" + "T" * 36])
        self.assertEqual(body["github_user"]["login"], "jas-user")
        self.assertEqual(body["installation"]["installation_id"], 98765)
        self.assertIn("jassi_github_oauth_state=", response.headers.get("set-cookie", ""))

    def test_callback_provider_failure_still_clears_state_cookie(self):
        class FailingProvider(FakeProvider):
            def exchange_code(self, **kwargs):
                raise api.GitHubOAuthProviderError("provider failed")
        api.app.state.github_oauth_provider = FailingProvider()
        self.client.cookies.set("jassi_github_oauth_state", "A" * 43, path="/v1/github/oauth/callback")
        response = self.client.post("/v1/github/oauth/callback/complete", headers={"X-JAS-SI-CSRF":"C"*43}, json={"state":"A"*43,"code":"github-authorization-code"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("jassi_github_oauth_state=", response.headers.get("set-cookie", ""))
        self.assertIn("max-age=0", response.headers.get("set-cookie", "").lower())

    def test_callback_token_revocation_failure_overrides_ownership_failure(self):
        class FailingRevokeProvider(FakeProvider):
            def revoke_token(self, token):
                self.revoked.append(token.access_token)
                raise RuntimeError("token revocation unavailable")

        class FailingOwnershipVerifier:
            def verify(self, *, user_access_token, installation_id):
                raise api.GitHubInstallationOwnershipError("ownership could not be verified")

        api.app.state.github_oauth_provider = FailingRevokeProvider()
        api.app.state.github_installation_ownership_verifier = FailingOwnershipVerifier()
        started = self.client.post(
            "/v1/customer/github/oauth/start",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={"installation_id": 98765},
        )
        self.assertEqual(started.status_code, 200, started.text)
        page = self.client.get(
            "/v1/github/oauth/callback?state=" + "A" * 43
            + "&code=github-authorization-code"
        )
        self.assertEqual(page.status_code, 200, page.text)
        response = self.client.post(
            "/v1/github/oauth/callback/complete",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={"state": "A" * 43, "code": "github-authorization-code"},
        )
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(
            api.app.state.github_oauth_provider.revoked, ["gho_" + "T" * 36]
        )
        cookie = response.headers.get("set-cookie", "").lower()
        self.assertIn("jassi_github_oauth_state=", cookie)
        self.assertIn("max-age=0", cookie)

    def test_callback_complete_rejects_wrong_state_cookie(self):
        response = self.client.post(
            "/v1/github/oauth/callback/complete",
            headers={"X-JAS-SI-CSRF": "C" * 43},
            json={
                "state": "A" * 43,
                "code": "github-authorization-code",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_all_oauth_routes_are_preview_only(self):
        self.settings.environment = "production"
        trusted_edge_headers = {"x-vercel-forwarded-for": "203.0.113.10"}
        start = self.client.post(
            "/v1/customer/github/oauth/start",
            headers={**trusted_edge_headers, "X-JAS-SI-CSRF": "C" * 43},
            json={"installation_id": 98765},
        )
        callback = self.client.get(
            "/v1/github/oauth/callback?state=" + "A" * 43
            + "&code=github-authorization-code",
            headers=trusted_edge_headers,
        )
        complete = self.client.post(
            "/v1/github/oauth/callback/complete",
            headers={**trusted_edge_headers, "X-JAS-SI-CSRF": "C" * 43},
            json={"state": "A" * 43, "code": "github-authorization-code"},
        )
        self.assertEqual(start.status_code, 404)
        self.assertEqual(callback.status_code, 404)
        self.assertEqual(complete.status_code, 404)
        self.assertEqual(api.app.state.github_oauth_service.started, 0)
        self.assertIsNone(api.app.state.github_oauth_service.consumed)
        self.assertIsNone(api.app.state.github_installation_claim_store.recorded)


if __name__ == "__main__":
    unittest.main(verbosity=2)
