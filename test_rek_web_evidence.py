"""Contract tests for mission-control evidence and run-control routes."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rek_agent import web
from rek_agent.artifacts import EvidenceRecorder
from rek_agent.engine import ResearchEngine
from rek_agent.http_client import HttpRequest, HttpResponse
from rek_agent.programs import EngagementProfile, ExecutionProfile


class EvidenceRouteTests(unittest.TestCase):
    def setUp(self):
        self.runs = dict(web.RUNS)
        self.defaults = dict(web._DEFAULTS)
        web.RUNS.clear()
        web._DEFAULTS.update(token="test-token-with-at-least-32-characters")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        profile = EngagementProfile("http://127.0.0.1:5055", ["127.0.0.1"])
        self.engine = ResearchEngine.create(profile, self.tmp.name)
        self.engine._new_run()
        recorder = EvidenceRecorder(self.engine.graph, self.engine.store)
        self.exchange = recorder.record_http(
            method="GET", url="http://127.0.0.1:5055/vuln/search?q=synthetic",
            request_headers={"Authorization": "Bearer synthetic-secret"}, request_body=b"",
            status=200, final_url="http://127.0.0.1:5055/vuln/search?q=synthetic",
            response_headers={"Content-Type": "text/html"}, response_body=b"synthetic-response",
            elapsed_ms=1,
        )
        self.artifact = self.engine.store.put(b"\x89PNG\r\nsynthetic", "browser-screenshot").id
        self.run = web.Run(self.engine.run_id, self.engine.profile.target, str(self.engine.graph.path), engine=self.engine)
        web.RUNS[self.run.run_id] = self.run
        web.app.config.update(TESTING=True)
        self.client = web.app.test_client()
        self.headers = {"X-REK-Token": web._DEFAULTS["token"], "Host": "127.0.0.1:5050"}

    def tearDown(self):
        self.engine.close()
        web.RUNS.clear()
        web.RUNS.update(self.runs)
        web._DEFAULTS.clear()
        web._DEFAULTS.update(self.defaults)

    def test_traffic_detail_artifact_and_report_routes(self):
        listed = self.client.get(f"/api/agent/{self.run.run_id}/exchanges", headers=self.headers)
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.get_json()["items"][0]["id"], self.exchange)
        detail = self.client.get(f"/api/agent/{self.run.run_id}/exchanges/{self.exchange}", headers=self.headers)
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.get_json()["request"]["headers"]["Authorization"], "<redacted>")
        self.assertEqual(detail.get_json()["response"]["body"], "synthetic-response")
        artifact = self.client.get(f"/api/agent/{self.run.run_id}/artifacts/{self.artifact}", headers=self.headers)
        self.assertEqual(artifact.status_code, 200)
        self.assertTrue(artifact.data.startswith(b"\x89PNG"))
        markdown = self.client.get(f"/api/agent/{self.run.run_id}/report.md", headers=self.headers)
        self.assertEqual(markdown.status_code, 200)
        self.assertIn(b"REK research report", markdown.data)

    def test_replay_pause_resume_and_dedup_routes(self):
        replay_response = HttpResponse(
            request=HttpRequest("GET", "http://127.0.0.1:5055/vuln/search?q=synthetic"),
            final_url="http://127.0.0.1:5055/vuln/search?q=synthetic", status=200,
            headers={"Content-Type": "text/html"}, body=b"synthetic-response",
            elapsed_ms=1, evidence_id=999,
        )
        with patch.object(self.engine.http, "replay", return_value=replay_response):
            replayed = self.client.post(
                f"/api/agent/{self.run.run_id}/exchanges/{self.exchange}/replay", headers=self.headers,
            )
        self.assertEqual(replayed.status_code, 200)
        self.assertEqual(replayed.get_json()["evidence_id"], 999)
        paused = self.client.post(f"/api/agent/{self.run.run_id}/pause", headers=self.headers)
        self.assertTrue(paused.get_json()["paused"])
        resumed = self.client.post(f"/api/agent/{self.run.run_id}/resume", headers=self.headers)
        self.assertTrue(resumed.get_json()["resumed"])
        dedup = self.client.get(f"/api/agent/{self.run.run_id}/dedup", headers=self.headers)
        self.assertEqual(dedup.status_code, 200)
        self.assertIn("clusters", dedup.get_json())

    def test_browser_launch_actions_takeover_and_close(self):
        class FakeBrowser:
            def __init__(self):
                self.id = "browser-synthetic"
                self.status = "running"
                self.current_url = "about:blank"
                self.headless = False
                self.operator_hold = False
                self.error = ""

            def start(self):
                return None

            def snapshot(self):
                return {"id": self.id, "status": self.status, "url": self.current_url,
                        "headless": self.headless, "operator_hold": self.operator_hold,
                        "error": self.error}

            def execute(self, command):
                if command["action"] == "goto":
                    self.current_url = command["url"]
                    return {"url": self.current_url}
                if command["action"] == "screenshot":
                    return {"artifact_id": "synthetic-image"}
                return {}

            def take_over(self):
                self.operator_hold = True

            def hand_back(self):
                self.operator_hold = False

            def stop(self):
                self.status = "stopped"

        fake = FakeBrowser()
        self.engine.profile.execution = ExecutionProfile.COMPREHENSIVE
        with patch.object(web, "BrowserSession", return_value=fake):
            created = self.client.post(f"/api/agent/{self.run.run_id}/browser", json={"headless": False}, headers=self.headers)
        self.assertEqual(created.status_code, 201)
        navigated = self.client.post(
            f"/api/agent/{self.run.run_id}/browser/browser-synthetic/action",
            json={"action": "goto", "url": "http://127.0.0.1:5055/login"}, headers=self.headers,
        )
        self.assertEqual(navigated.status_code, 200)
        screenshot = self.client.post(
            f"/api/agent/{self.run.run_id}/browser/browser-synthetic/action",
            json={"action": "screenshot"}, headers=self.headers,
        )
        self.assertEqual(screenshot.get_json()["artifact_id"], "synthetic-image")
        takeover = self.client.post(f"/api/agent/{self.run.run_id}/browser/browser-synthetic/takeover", headers=self.headers)
        self.assertTrue(takeover.get_json()["operator_hold"])
        handback = self.client.post(f"/api/agent/{self.run.run_id}/browser/browser-synthetic/handback", headers=self.headers)
        self.assertFalse(handback.get_json()["operator_hold"])
        stopped = self.client.post(f"/api/agent/{self.run.run_id}/browser/browser-synthetic/stop", headers=self.headers)
        self.assertEqual(stopped.status_code, 200)

    def test_static_code_is_local_but_run_data_requires_token(self):
        self.assertEqual(self.client.get("/static/app.js", headers={"Host": "127.0.0.1"}).status_code, 200)
        self.assertEqual(self.client.get("/static/style.css", headers={"Host": "127.0.0.1"}).status_code, 200)
        self.assertEqual(self.client.get(f"/api/agent/{self.run.run_id}/exchanges", headers={"Host": "127.0.0.1"}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
