import os
import unittest
import re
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
        dashboard.PUBLIC_DEMO_MODE = True
        dashboard.app.config.update(TESTING=True, SECRET_KEY="test-secret-key", SESSION_COOKIE_SECURE=False)
        self.client = dashboard.app.test_client()

    def tearDown(self):
        dashboard.PUBLIC_DEMO_MODE = False
        self.env.stop()

    def test_public_demo_dashboard_and_read_only_apis(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/api/overview").status_code, 200)
        self.assertEqual(self.client.get("/api/events").status_code, 200)
        self.assertEqual(self.client.get("/api/indicators").status_code, 200)
        self.assertEqual(self.client.get("/api/techniques").status_code, 200)


    def test_login_required_when_public_demo_mode_is_disabled(self):
        dashboard.PUBLIC_DEMO_MODE = False
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_valid_login_creates_authenticated_session(self):
        dashboard.PUBLIC_DEMO_MODE = False
        page = self.client.get("/login")
        self.assertEqual(page.status_code, 200)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        response = self.client.post("/login", data={"username": "operator-test", "password": "a-test-password-that-is-long", "csrf_token": token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/").status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("role"), "admin")

    def test_logout_clears_authenticated_session(self):
        dashboard.PUBLIC_DEMO_MODE = False
        with self.client.session_transaction() as sess:
            sess["authenticated"] = True
            sess["role"] = "admin"
            sess["csrf_token"] = "logout-csrf"
        response = self.client.post("/logout", data={"csrf_token": "logout-csrf"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/").status_code, 302)

    def test_analyst_can_view_dashboard_but_cannot_access_splunk(self):
        os.environ["DASHBOARD_ANALYST_USERNAME"] = "analyst-test"
        os.environ["DASHBOARD_ANALYST_PASSWORD"] = "another-test-password-long"
        dashboard.PUBLIC_DEMO_MODE = False
        page = self.client.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        response = self.client.post("/login", data={"username": "analyst-test", "password": "another-test-password-long", "csrf_token": token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/api/overview").status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("role"), "analyst")
            csrf = sess.get("csrf_token")
        self.assertEqual(self.client.get("/api/splunk/status").status_code, 403)
        search_response = self.client.post(
            "/api/splunk/search",
            json={"search_id": "failed_logins"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(search_response.status_code, 403)
        os.environ.pop("DASHBOARD_ANALYST_USERNAME", None)
        os.environ.pop("DASHBOARD_ANALYST_PASSWORD", None)

    def test_admin_can_access_splunk_status_endpoint(self):
        dashboard.PUBLIC_DEMO_MODE = False
        page = self.client.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        self.client.post("/login", data={"username": "operator-test", "password": "a-test-password-that-is-long", "csrf_token": token})
        self.assertEqual(self.client.get("/api/splunk/status").status_code, 200)

    def test_splunk_status_requires_authentication(self):
        response = self.client.get("/api/splunk/status")
        self.assertEqual(response.status_code, 401)

    def test_splunk_search_requires_authentication(self):
        response = self.client.post("/api/splunk/search", json={"search_id": "failed_logins"})
        self.assertEqual(response.status_code, 401)

    def test_arbitrary_spl_is_rejected_after_authentication(self):
        with self.client.session_transaction() as sess:
            sess["authenticated"] = True
            sess["role"] = "admin"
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
