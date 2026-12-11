import unittest

from fastapi.testclient import TestClient

from jas_si_agent.api import app


class DashboardRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_root_serves_developer_console(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.headers["content-type"])
        self.assertIn("JAS-SI Reality-Based", response.text)
        self.assertIn("/v1/authorize", response.text)
        self.assertIn("X-API-Key", response.text)

    def test_dashboard_links_openapi_and_docs(self):
        response = self.client.get("/")
        self.assertIn('href="/docs"', response.text)
        self.assertIn('href="/openapi.json"', response.text)
        self.assertIn('href="/health"', response.text)
        self.assertIn('data-lang="curl"', response.text)
        self.assertIn('data-lang="python"', response.text)
        self.assertIn('data-lang="php"', response.text)
        self.assertIn('data-lang="node"', response.text)

    def test_console_points_customers_to_gated_self_service_portal(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn('href="/customer"', response.text)
        self.assertIn("when its dedicated database roles", response.text)
        self.assertIn("technical usage and event history", response.text)
        self.assertIn("These units are not money", response.text)

    def test_health_endpoint_remains_json(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(
            response.headers["content-type"].startswith("application/json")
        )
        self.assertEqual(response.json()["status"], "ok")


    def test_quickstart_node_sample_does_not_break_page_script(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn('const snippets = {', response.text)
        self.assertIn('node: {label:', response.text)
        self.assertIn('baseUrl.endsWith("/")', response.text)
        self.assertNotIn('${process.env.JAS_SI_BASE_URL}', response.text)
        self.assertIn('navigator.clipboard && window.isSecureContext', response.text)
        self.assertIn('document.execCommand("copy")', response.text)

    def test_dashboard_distinguishes_api_readiness_from_agent_runtime(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn('fetch("/ready"', response.text)
        self.assertIn('Agent runtime:', response.text)
        self.assertIn('readiness is separate from runtime readiness', response.text)
        self.assertIn(').catch(() => null)', response.text)
        self.assertIn('Runtime readiness unavailable', response.text)
        self.assertIn('runtime remains not verified', response.text)

    def test_quickstart_examples_validate_credentials_and_report_http_errors(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Set JAS_SI_BASE_URL first", response.text)
        self.assertIn("Set JAS_SI_API_KEY first", response.text)
        self.assertIn(r"\${JAS_SI_BASE_URL", response.text)
        self.assertIn(r"\${JAS_SI_API_KEY", response.text)
        self.assertIn(r"\${JAS_SI_BASE_URL%/}", response.text)
        self.assertIn("--fail-with-body", response.text)
        self.assertIn("urllib.error.HTTPError", response.text)
        self.assertIn("CURLOPT_TIMEOUT => 20", response.text)
        self.assertIn("CURLINFO_RESPONSE_CODE", response.text)


if __name__ == "__main__":
    unittest.main()
