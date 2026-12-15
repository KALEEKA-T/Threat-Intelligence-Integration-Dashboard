import os
import unittest
from unittest.mock import patch

import app as dashboard


class DashboardSecurityTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            "PUBLIC_DEMO_MODE": "true",
            "COOKIE_SECURE": "false",
            "DASHBOARD_USERNAME": "operator-test",
            "DASHBOARD_PASSWORD": "a-test-password-that-is-long",
            "SPLUNK_HOST": "",
            "SPLUNK_TOKEN": "",
        }, clear=False)
        self.env.start()
        dashboard.app.config.update(TESTING=True, SECRET_KEY="test-secret-key", SESSION_COOKIE_SECURE=False)
        self.client = dashboard.app.test_client()

    def tearDown(self):
        self.env.stop()

    def test_public_demo_dashboard_and_read_only_apis(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/api/overview").status_code, 200)
        self.assertEqual(self.client.get("/api/events").status_code, 200)
        self.assertEqual(self.client.get("/api/indicators").status_code, 200)
        self.assertEqual(self.client.get("/api/techniques").status_code, 200)

    def test_splunk_status_requires_authentication(self):
        response = self.client.get("/api/splunk/status")
        self.assertEqual(response.status_code, 401)

    def test_splunk_search_requires_authentication(self):
        response = self.client.post("/api/splunk/search", json={"search_id": "failed_logins"})
        self.assertEqual(response.status_code, 401)

    def test_arbitrary_spl_is_rejected_after_authentication(self):
        with self.client.session_transaction() as sess:
            sess["authenticated"] = True
            sess["csrf_token"] = "test-csrf"
        response = self.client.post(
            "/api/splunk/search",
            json={"query": "search index=* | delete"},
            headers={"X-CSRF-Token": "test-csrf"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Arbitrary SPL is disabled", response.get_json()["error"])

    def test_post_without_csrf_is_rejected(self):
        with self.client.session_transaction() as sess:
            sess["authenticated"] = True
        response = self.client.post("/api/splunk/search", json={"search_id": "failed_logins"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "Invalid CSRF token")


if __name__ == "__main__":
    unittest.main()
