import unittest

from fastapi.testclient import TestClient

from jas_si_agent.api import app


class CustomerPortalUiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_portal_masks_one_time_api_key_by_default(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="new-key-value" type="password"', response.text)
        self.assertIn('id="toggle-new-key"', response.text)
        self.assertIn('id="copy-new-key"', response.text)
        self.assertIn('id="hide-new-key"', response.text)

    def test_portal_clears_one_time_key_and_does_not_persist_it(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn("function clearNewlyIssuedKey()", response.text)
        self.assertIn("newlyIssuedApiKey=null", response.text)
        self.assertIn("5*60*1000", response.text)
        self.assertNotIn("localStorage", response.text)
        self.assertNotIn("sessionStorage", response.text)

    def test_portal_remasks_key_when_clipboard_fallback_throws(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn("try{\n    field.type='text';field.focus();field.select();", response.text)
        self.assertIn("}finally{\n    field.type=previousType;field.setSelectionRange(0,0);", response.text)

    def test_portal_confirms_key_revocation_before_request(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Revoke this API key?", response.text)
        self.assertIn("button.disabled=true", response.text)

    def test_portal_maps_api_key_list_failures_to_safe_status_messages(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn("function apiKeyListErrorMessage(response,data)", response.text)
        self.assertIn("Your customer session has expired.", response.text)
        self.assertIn("Your customer account is not permitted", response.text)
        self.assertIn("Customer API key management is not configured", response.text)
        self.assertIn("Could not load API keys (HTTP '+response.status+').", response.text)
        self.assertIn("X-JAS-SI-Request-ID", response.text)
        self.assertIn("new Set([", response.text)

    def test_portal_displays_api_key_id_without_exposing_secret(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Key ID: '+key.key_id", response.text)
        self.assertIn("Copy Key ID", response.text)
        self.assertIn("navigator.clipboard.writeText(keyId)", response.text)
        self.assertIn("key.key_prefix", response.text)
        self.assertNotIn("key.token", response.text)


    def test_portal_shows_personalized_christmas_card_and_print_option(self):
        response = self.client.get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="christmas-print"', response.text)
        self.assertIn('id="christmas-org"', response.text)
        self.assertIn('id="christmas-print-button"', response.text)
        self.assertIn("Christmas Appreciation 2026", response.text)
        self.assertIn("window.print()", response.text)
        self.assertIn(
            "document.getElementById('christmas-org').textContent=data.organization_name;",
            response.text,
        )


if __name__ == "__main__":
    unittest.main()
