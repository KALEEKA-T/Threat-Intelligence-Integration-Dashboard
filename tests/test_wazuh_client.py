import os
import unittest
from unittest.mock import patch, Mock

from wazuh_client import (
    WazuhManagerClient,
    WazuhIndexerClient,
    WazuhConfigurationError,
)


class WazuhClientTests(unittest.TestCase):
    def test_manager_authenticates_and_lists_agents(self):
        env = {
            "WAZUH_API_URL": "https://manager.example.test",
            "WAZUH_API_USERNAME": "readonly",
            "WAZUH_API_PASSWORD": "not-a-real-password",
            "WAZUH_VERIFY_SSL": "true",
        }
        auth_response = Mock(status_code=200, text="jwt-test-token")
        data_response = Mock(status_code=200)
        data_response.json.return_value = {
            "error": 0,
            "data": {"affected_items": [{"id": "001", "name": "test-host", "status": "active"}]},
        }
        with patch.dict(os.environ, env, clear=False), \
             patch("wazuh_client.requests.post", return_value=auth_response) as auth, \
             patch("wazuh_client.requests.request", return_value=data_response) as request:
            agents = WazuhManagerClient().get_agents()
        self.assertEqual(agents[0]["id"], "001")
        self.assertIn("/security/user/authenticate?raw=true", auth.call_args.args[0])
        self.assertEqual(request.call_args.kwargs["headers"]["Authorization"], "Bearer jwt-test-token")

    def test_indexer_queries_wazuh_5_findings_stream(self):
        env = {
            "WAZUH_INDEXER_URL": "https://indexer.example.test",
            "WAZUH_INDEXER_USERNAME": "readonly",
            "WAZUH_INDEXER_PASSWORD": "not-a-real-password",
            "WAZUH_VERIFY_SSL": "true",
        }
        response = Mock(status_code=200)
        response.json.return_value = {
            "hits": {"hits": [{"_source": {
                "@timestamp": "2026-12-29T10:00:00Z",
                "wazuh": {
                    "agent": {"id": "001", "name": "KALEEKA-WINDOWS"},
                    "rule": {"id": "1001", "title": "Windows login failure", "level": "high"},
                },
                "source": {"ip": "192.0.2.10"},
                "user": {"name": "student"},
                "event": {"outcome": "failure"},
                "message": "Authentication failed",
            }}]},
        }
        with patch.dict(os.environ, env, clear=False), \
             patch("wazuh_client.requests.post", return_value=response) as post:
            alerts = WazuhIndexerClient().get_alerts()
        self.assertIn("/wazuh-findings-v5*/_search", post.call_args.args[0])
        self.assertEqual(alerts[0]["agent_name"], "KALEEKA-WINDOWS")
        self.assertEqual(alerts[0]["severity"], "High")
        self.assertEqual(alerts[0]["action"], "Denied")
        self.assertEqual(alerts[0]["source_ip"], "192.0.2.10")

    def test_manager_rejects_non_https_url(self):
        env = {
            "WAZUH_API_URL": "http://manager.example.test",
            "WAZUH_API_USERNAME": "readonly",
            "WAZUH_API_PASSWORD": "not-a-real-password",
        }
        with patch.dict(os.environ, env, clear=False):
            with self.assertRaises(WazuhConfigurationError):
                WazuhManagerClient()

    def test_wazuh_5_finding_normalization_handles_missing_fields(self):
        normalized = WazuhIndexerClient._normalize({})
        self.assertEqual(normalized["severity"], "Low")
        self.assertEqual(normalized["source_ip"], "—")
        self.assertEqual(normalized["agent_id"], "000")


if __name__ == "__main__":
    unittest.main()
