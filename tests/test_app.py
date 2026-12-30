import os
import re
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
            "DASHBOARD_ANALYST_USERNAME": "",
            "DASHBOARD_ANALYST_PASSWORD": "",
            "WAZUH_API_URL": "",
            "WAZUH_API_USERNAME": "",
            "WAZUH_API_PASSWORD": "",
            "WAZUH_INDEXER_URL": "",
            "WAZUH_INDEXER_USERNAME": "",
            "WAZUH_INDEXER_PASSWORD": "",
        }, clear=False)
        self.env.start()
        dashboard.PUBLIC_DEMO_MODE = True
        dashboard.app.config.update(TESTING=True, SECRET_KEY="test-secret-key", SESSION_COOKIE_SECURE=False)
        self.client = dashboard.app.test_client()

    def tearDown(self):
        dashboard.PUBLIC_DEMO_MODE = False
        self.env.stop()

    def login_as(self, username, password):
        page = self.client.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        return self.client.post("/login", data={
            "username": username, "password": password, "csrf_token": token
        })

    def test_public_demo_dashboard_and_demo_apis(self):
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

    def test_valid_login_creates_admin_session(self):
        dashboard.PUBLIC_DEMO_MODE = False
        response = self.login_as("operator-test", "a-test-password-that-is-long")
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

    def test_analyst_can_view_dashboard_but_not_admin_diagnostics(self):
        os.environ["DASHBOARD_ANALYST_USERNAME"] = "analyst-test"
        os.environ["DASHBOARD_ANALYST_PASSWORD"] = "another-test-password-long"
        dashboard.PUBLIC_DEMO_MODE = False
        self.assertEqual(self.login_as("analyst-test", "another-test-password-long").status_code, 302)
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/api/overview").status_code, 200)
        self.assertEqual(self.client.get("/api/wazuh/connection").status_code, 403)

    def test_admin_can_access_wazuh_connection_endpoint(self):
        dashboard.PUBLIC_DEMO_MODE = False
        self.login_as("operator-test", "a-test-password-that-is-long")
        response = self.client.get("/api/wazuh/connection")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"manager": False, "indexer": False})

    def test_wazuh_connection_requires_authentication(self):
        self.assertEqual(self.client.get("/api/wazuh/connection").status_code, 401)

    def test_agents_endpoint_is_safe_in_synthetic_public_demo_mode(self):
        self.assertEqual(self.client.get("/api/agents").status_code, 200)

    def test_events_include_explicit_synthetic_provenance(self):
        response = self.client.get("/api/events")
        self.assertEqual(response.status_code, 200)
        rows = response.get_json()
        self.assertTrue(rows)
        self.assertTrue(all(row["data_source"] == "synthetic_demo" and row["is_live"] is False for row in rows))

    def test_ioc_correlation_reports_source_and_matches(self):
        with patch.object(dashboard, "live_events", return_value=[
            {"source_ip": "198.51.100.24", "event_type": "Connection observed", "details": "Lab event"}
        ]):
            response = self.client.get("/api/correlation")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["source"], "wazuh_indexer")
        self.assertEqual(payload["match_count"], 1)
        self.assertEqual(payload["matches"][0]["indicator"], "198.51.100.24")

    def test_ioc_correlation_labels_demo_fallback(self):
        response = self.client.get("/api/correlation")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["source"], "synthetic_demo")
        self.assertEqual(response.get_json()["indicator_source"], "synthetic_reference")

    def test_overview_survives_manager_failure_and_reports_partial_sources(self):
        with patch.object(dashboard, "live_events", return_value=[
            {"event_type": "Authentication failure", "action": "Denied", "severity": "High"}
        ]), patch.object(dashboard, "live_agents", side_effect=dashboard.WazuhConnectionError("unavailable")):
            response = self.client.get("/api/overview")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["data_sources"]["events"], "wazuh_indexer")
        self.assertEqual(payload["data_sources"]["agents"], "synthetic_demo")
        self.assertEqual(payload["event_count"], 1)

    def test_events_fall_back_to_synthetic_data_when_indexer_is_offline(self):
        with patch.object(dashboard, "live_events", side_effect=dashboard.WazuhConnectionError("offline")):
            response = self.client.get("/api/events")
        self.assertEqual(response.status_code, 200)
        rows = response.get_json()
        self.assertTrue(rows)
        self.assertTrue(all(row["data_source"] == "synthetic_demo" and row["is_live"] is False for row in rows))

    def test_agents_fall_back_to_synthetic_data_when_manager_is_offline(self):
        with patch.object(dashboard, "live_agents", side_effect=dashboard.WazuhConnectionError("offline")):
            response = self.client.get("/api/agents")
        self.assertEqual(response.status_code, 200)
        rows = response.get_json()
        self.assertTrue(rows)
        self.assertTrue(all(row["data_source"] == "synthetic_demo" and row["is_live"] is False for row in rows))

    def test_correlation_falls_back_to_synthetic_events_when_indexer_is_offline(self):
        with patch.object(dashboard, "live_events", side_effect=dashboard.WazuhConnectionError("offline")):
            response = self.client.get("/api/correlation")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["source"], "synthetic_demo")

    def test_health_endpoint_discloses_only_status(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_post_without_csrf_is_rejected(self):
        dashboard.PUBLIC_DEMO_MODE = False
        with self.client.session_transaction() as sess:
            sess["authenticated"] = True
            sess["role"] = "admin"
        response = self.client.post("/logout")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "Invalid CSRF token")


if __name__ == "__main__":
    unittest.main()
