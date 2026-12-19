import json
import shutil
import subprocess
import unittest

from jas_si_agent.api import app
from fastapi.testclient import TestClient


class CustomerApiKeyListErrorBehaviorTests(unittest.TestCase):
    def test_portal_serves_the_customer_page(self):
        response = TestClient(app).get("/customer")
        self.assertEqual(response.status_code, 200)
        self.assertIn("function apiKeyListErrorMessage(response,data)", response.text)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for browser-helper behavior tests")
    def test_api_key_list_error_helper_handles_status_and_request_id(self):
        response = TestClient(app).get("/customer")
        self.assertEqual(response.status_code, 200)
        source = response.text
        start = source.index("function apiKeyListErrorMessage(response,data)")
        end = source.index("\nasync function loadApiKeys()", start)
        helper = source[start:end]
        cases = [
            (401, {}, "X-Request-ID", "req-401",
             "Your customer session has expired. Sign in again to view API keys. (Request ID: req-401)"),
            (403, {}, "X-JAS-SI-Request-ID", "req-403",
             "Your customer account is not permitted to manage API keys. (Request ID: req-403)"),
            (503, {"detail": "Customer API key management is not configured"}, "X-Request-ID", "req-503",
             "Customer API key management is not configured (Request ID: req-503)"),
            (503, {"detail": "database password leaked"}, "X-Request-ID", "req-safe",
             "API-key service is temporarily unavailable. (Request ID: req-safe)"),
            (502, {}, "X-Request-ID", "req-502",
             "Could not load API keys (HTTP 502). (Request ID: req-502)"),
            (503, {}, "X-Request-ID", "",
             "API-key service is temporarily unavailable."),
        ]
        script = helper + "\n" + """
const cases = """ + json.dumps(cases) + """;
for (const [status, data, header, requestId, expected] of cases) {
  const response = {
    status,
    headers: { get: name => name === header ? requestId : null }
  };
  const actual = apiKeyListErrorMessage(response, data);
  if (actual !== expected) {
    throw new Error(JSON.stringify({status, actual, expected}));
  }
}
"""
        completed = subprocess.run(
            [shutil.which("node"), "-e", script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)


if __name__ == "__main__":
    unittest.main()
