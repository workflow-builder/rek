"""Offline contract tests for the local swarm console."""
import json
import subprocess
import sys
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from rek_agent.cli import build_parser
from rek_agent.graph import KnowledgeGraph
from rek_agent.engine import ResearchEngine
from rek_agent.programs import EngagementProfile
from rek_agent import web


class WebContractTests(unittest.TestCase):
    def setUp(self):
        self.defaults = dict(web._DEFAULTS)
        self.runs = dict(web.RUNS)
        web.RUNS.clear()
        web._DEFAULTS.update(token="test-token-with-at-least-32-characters", scope=None, out_scope=None)
        web.app.config.update(TESTING=True)
        self.client = web.app.test_client()
        self.headers = {"X-REK-Token": web._DEFAULTS["token"], "Host": "127.0.0.1:5050"}

    def tearDown(self):
        web.RUNS.clear()
        web.RUNS.update(self.runs)
        web._DEFAULTS.clear()
        web._DEFAULTS.update(self.defaults)

    def test_per_launch_token_and_loopback_host_are_required(self):
        self.assertEqual(self.client.get("/", headers={"Host": "127.0.0.1"}).status_code, 403)
        self.assertEqual(self.client.get("/", headers={**self.headers, "Host": "untrusted.invalid"}).status_code, 403)
        response = self.client.get("/", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Agent swarm", response.data)

    def test_page_assets_are_served_and_unknown_assets_are_not(self):
        page = self.client.get("/", headers=self.headers).get_data(as_text=True)
        for name in ("style.css", "flow.js", "resources.js", "app.js"):
            self.assertIn(f"/static/{name}", page)
            response = self.client.get(f"/static/{name}", headers={"Host": "127.0.0.1"})
            self.assertEqual(response.status_code, 200, name)
        self.assertEqual(self.client.get("/static/web.py", headers=self.headers).status_code, 404)

    def test_target_is_the_only_required_hunt_input(self):
        run = web.Run("run-synthetic", "example.com", "unused.db")
        with patch.object(web, "create_hunt", return_value=run) as create:
            response = self.client.post("/api/hunts", json={"target": "example.com"}, headers=self.headers)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.get_json()["run_id"], "run-synthetic")
        create.assert_called_once()
        self.assertEqual(create.call_args.args[0], "example.com")
        self.assertEqual(create.call_args.kwargs["profile"].target, "example.com")
        self.assertEqual(self.client.post("/api/hunts", json={}, headers=self.headers).status_code, 400)

    def test_start_rejects_invalid_scope_without_starting_work(self):
        with patch.object(web, "create_hunt", side_effect=ValueError("scope required")):
            response = self.client.post("/api/hunts", json={"target": "invalid"}, headers=self.headers)
        self.assertEqual(response.status_code, 400)
        self.assertIn("scope required", response.get_json()["error"])

    def test_state_stop_and_human_finding_review(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "web.db"
            graph = KnowledgeGraph(path)
            asset = graph.add_asset("root_domain", "example.com")
            finding = graph.add_finding("Synthetic candidate", "low", evidence="fixture", asset_id=asset)
            with patch("rek_agent.graph.time.time", return_value=1234.5):
                graph.record_exchange("http", "example.com", {"url": "https://example.com"}, {"status": 200}, task_id="task-1")
            graph.close()
            run = web.Run("run-review", "example.com", str(path))
            web.RUNS[run.run_id] = run

            state = self.client.get(f"/api/agent/{run.run_id}/state", headers=self.headers)
            self.assertEqual(state.status_code, 200)
            self.assertEqual(state.get_json()["findings"][0]["status"], "candidate")
            self.assertEqual(state.get_json()["activity"], [["task-1", 1234.5]])

            rejected = self.client.post(
                f"/api/agent/{run.run_id}/findings/{finding}", json={"status": "invalid"}, headers=self.headers,
            )
            self.assertEqual(rejected.status_code, 400)
            reviewed = self.client.post(
                f"/api/agent/{run.run_id}/findings/{finding}",
                json={"status": "verified", "note": "reproduced in synthetic fixture"}, headers=self.headers,
            )
            self.assertEqual(reviewed.status_code, 200)
            self.assertEqual(reviewed.get_json()["verification"], "verified")

            stopped = self.client.post(f"/api/agent/{run.run_id}/stop", headers=self.headers)
            self.assertEqual(stopped.status_code, 200)
            self.assertTrue(run.stop_requested)

    def test_skill_catalog_and_report_are_available(self):
        response = self.client.get("/api/skills", headers=self.headers)
        names = {item["name"] for item in response.get_json()}
        self.assertIn("attack-surface-mapping", names)
        self.assertIn("finding-evidence", names)
        run = web.Run("run-report", "example.com", "unused.db")
        web.RUNS[run.run_id] = run
        report = self.client.get(f"/api/agent/{run.run_id}/report", headers=self.headers)
        self.assertEqual(report.status_code, 200)
        self.assertEqual(report.get_json()["status"], "starting")
    def test_existing_run_can_be_restored_after_console_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), directory)
            engine._new_run()
            engine._queue_intent("reporter", "research-report", {"format": "json+markdown"})
            engine._drain()
            engine.queue.finish(engine.run_id)
            run_dir = engine.run_dir
            run_id = engine.run_id
            engine.close()

            restored = web.load_hunt(run_dir)
            self.addCleanup(restored.engine.close)
            self.assertTrue(restored.done)
            response = self.client.get(f"/api/agent/{run_id}/state", headers=self.headers)
            self.assertEqual(response.status_code, 200)
            state = response.get_json()
            self.assertEqual(state["run_id"], run_id)
            self.assertEqual(state["target"], "example.com")
            self.assertTrue(state["done"])
            resumed = self.client.post(f"/api/agent/{run_id}/resume", headers=self.headers)
            self.assertEqual(resumed.status_code, 200)
            self.assertEqual(resumed.get_json()["queued"], 0)
            restored.thread.join(timeout=5)
            self.assertFalse(restored.thread.is_alive())
            tasks = restored.engine.graph.list_tasks()
            self.assertEqual(sum(task["role"] == "reporter" for task in tasks), 1)
            self.assertEqual(len({(task["role"], task["skill"], task["goal"]) for task in tasks}), len(tasks))
    def test_saved_sessions_are_listed_and_reopened(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(web, "CONFIG_DIR", Path(directory)):
            engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), Path(directory) / "runs")
            engine._new_run()
            run_id = engine.run_id
            engine.queue.finish(run_id)
            engine.close()

            response = self.client.get("/api/sessions", headers=self.headers)
            self.assertEqual(response.status_code, 200)
            item = next(item for item in response.get_json()["items"] if item["run_id"] == run_id)
            self.assertEqual(item["target"], "example.com")
            self.assertEqual(item["queued"], 0)
            opened = self.client.post(f"/api/sessions/{run_id}/open", headers=self.headers)
            self.assertEqual(opened.status_code, 200)
            self.assertEqual(opened.get_json()["run_id"], run_id)
            web.RUNS[run_id].engine.close()

    def _saved_session(self, state="completed"):
        engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), web.CONFIG_DIR / "runs")
        try:
            engine._new_run()
            engine.queue._run_state(engine.run_id, state)
            (engine.run_dir / "report.md").write_text("test report")
            return engine.run_dir
        finally:
            engine.close()

    def test_delete_open_session_removes_only_its_files_and_cached_run(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(web, "CONFIG_DIR", Path(directory)):
            other = self._saved_session()
            path = self._saved_session("failed")
            endpoint = f"/api/sessions/{path.name}"
            self.assertEqual(self.client.post(endpoint + "/open", headers=self.headers).status_code, 200)
            run = web.RUNS[path.name]
            with patch.object(run.engine, "close", wraps=run.engine.close) as close:
                response = self.client.delete(endpoint, headers=self.headers)
                self.assertEqual(response.get_json(), {"deleted": path.name})
                close.assert_called_once()
            self.assertNotIn(path.name, web.RUNS)
            self.assertFalse(path.exists())
            self.assertEqual((other / "report.md").read_text(), "test report")
            self.assertEqual(self.client.post(endpoint + "/open", headers=self.headers).status_code, 404)
            self.assertEqual(self.client.delete(endpoint, headers=self.headers).status_code, 404)
            items = self.client.get("/api/sessions", headers=self.headers).get_json()["items"]
            self.assertEqual([item["run_id"] for item in items], [other.name])
            self.assertEqual(items[0]["delete_blocked"], "")

    def test_delete_unopened_session_requires_auth_and_rejects_aliases(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(web, "CONFIG_DIR", Path(directory)):
            path = self._saved_session("cancelled")
            endpoint = f"/api/sessions/{path.name}"
            self.assertEqual(self.client.delete(endpoint).status_code, 403)
            link = path.parent / "run-0123456789abcdef"
            link.symlink_to(path, target_is_directory=True)
            for name in (link.name, "run-invalid", "run-ffffffffffffffff"):
                response = self.client.delete(f"/api/sessions/{name}", headers=self.headers)
                self.assertEqual(response.status_code, 404)
            self.assertTrue(path.is_dir())
            self.assertEqual(self.client.delete(endpoint, headers=self.headers).status_code, 200)
            self.assertFalse(path.exists())
            self.assertEqual(self.client.get("/api/sessions", headers=self.headers).get_json()["items"], [])

    def test_delete_rechecks_session_state_and_open_browsers(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(web, "CONFIG_DIR", Path(directory)):
            for state in ("running", "paused"):
                path = self._saved_session(state)
                endpoint = f"/api/sessions/{path.name}"
                self.assertEqual(self.client.delete(endpoint, headers=self.headers).status_code, 409)
                self.assertTrue(path.is_dir())
            path = self._saved_session()
            endpoint = f"/api/sessions/{path.name}"
            run = web.load_hunt(path)
            self.addCleanup(run.engine.close)
            run.done = False
            self.assertEqual(self.client.delete(endpoint, headers=self.headers).status_code, 409)
            run.done = True
            run.browsers["open"] = object()
            self.assertEqual(self.client.delete(endpoint, headers=self.headers).status_code, 409)
            items = self.client.get("/api/sessions", headers=self.headers).get_json()["items"]
            self.assertTrue(all(item["delete_blocked"] for item in items))
            self.assertEqual((path / "report.md").read_text(), "test report")

    def test_delete_rejects_in_flight_session_requests(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(web, "CONFIG_DIR", Path(directory)):
            path = self._saved_session()
            endpoint = f"/api/sessions/{path.name}"
            started, release = threading.Event(), threading.Event()
            load = web.load_hunt

            def hold_open(run_path):
                started.set()
                release.wait(timeout=5)
                return load(run_path)

            with patch.object(web, "load_hunt", hold_open), ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(web.app.test_client().post, endpoint + "/open", headers=self.headers)
                try:
                    self.assertTrue(started.wait(timeout=5))
                    self.assertEqual(self.client.delete(endpoint, headers=self.headers).status_code, 409)
                    self.assertTrue(path.exists())
                finally:
                    release.set()
                self.assertEqual(pending.result().status_code, 200)
            self.assertEqual(self.client.delete(endpoint, headers=self.headers).status_code, 200)

    def test_legacy_unstarted_checklist_tasks_are_retired_on_restore(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), directory)
            engine._new_run()
            intent = engine._queue_intent(
                "xss-reviewer", "client-side-security", {"url": "https://example.com/search?q=test"}
            )
            engine._queue_intent("reporter", "research-report", {"format": "json+markdown"})
            run_dir = engine.run_dir
            engine.close()
            (run_dir / "engine-config.json").unlink()

            restored = web.load_hunt(run_dir)
            self.addCleanup(restored.engine.close)
            self.assertEqual(restored.engine.queue.get_intent(intent).state, "cancelled")
            states = {task["role"]: task["status"] for task in restored.engine.graph.list_tasks()}
            self.assertEqual(states["xss-reviewer"], "cancelled")
            self.assertEqual(states["reporter"], "queued")
    def test_restore_can_enable_adaptive_planner_explicitly(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), directory)
            engine._new_run()
            engine.queue.finish(engine.run_id)
            run_dir = engine.run_dir
            engine.close()
            with patch.object(web, "configure_model", return_value={}):
                restored = web.load_hunt(run_dir, adaptive=True)
            self.addCleanup(restored.engine.close)
            self.assertTrue(restored.engine.config.adaptive)
            self.assertIsNotNone(restored.engine.planner)
            saved = json.loads((run_dir / "engine-config.json").read_text(encoding="utf-8"))
            self.assertTrue(saved["adaptive"])
    def test_console_adaptive_flag_overrides_restored_config(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), directory)
            engine._new_run()
            engine.queue.finish(engine.run_id)
            run_dir = engine.run_dir
            engine.close()
            seen = {}

            def fake_load(path, adaptive=None):
                seen["adaptive"] = adaptive
                return web.Run("run-restored", "example.com", "unused.db", done=True)

            with patch.object(web, "load_hunt", side_effect=fake_load), \
                    patch.object(web, "configure_model", return_value={}), \
                    patch.object(web.app, "run"):
                old_defaults = dict(web._DEFAULTS)
                try:
                    web.main([
                        "--no-browser", "--no-adaptive", "--resume", str(run_dir),
                        "--max-intents", "12",
                    ])
                    self.assertIs(seen["adaptive"], False)
                    self.assertFalse(web._DEFAULTS["adaptive"])
                    web.main(["--no-browser", "--adaptive", "--resume", str(run_dir)])
                    self.assertIs(seen["adaptive"], True)
                    self.assertTrue(web._DEFAULTS["adaptive"])
                    web.main(["--no-browser", "--resume", str(run_dir)])
                    self.assertIsNone(seen["adaptive"])
                    self.assertTrue(web._DEFAULTS["adaptive"])
                finally:
                    web._DEFAULTS.clear()
                    web._DEFAULTS.update(old_defaults)
    def test_research_direction_is_persistent_and_queues_scoped_work(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(web, "_start_run_thread", return_value=True):
            engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), directory)
            engine._new_run()
            run = web.Run(engine.run_id, engine.profile.target, str(engine.graph.path), engine=engine, done=True)
            web.RUNS[run.run_id] = run
            self.addCleanup(engine.close)
            response = self.client.post(
                f"/api/agent/{run.run_id}/goals",
                json={"goals": "Prioritize service ownership boundaries"}, headers=self.headers,
            )
            self.assertEqual(response.status_code, 200)
            payload = response.get_json()
            self.assertTrue(payload["resumed"])
            self.assertGreater(payload["queued"], 0)
            self.assertIn("service ownership", (engine.run_dir / "profile.json").read_text())
            self.assertEqual(engine.profile.source["operator_goals"], "Prioritize service ownership boundaries")
            tasks = engine.graph.list_tasks()
            self.assertGreaterEqual(len(tasks), payload["queued"])
            for task in tasks:
                self.assertIn("example.com", task["goal"])
            state = self.client.get(f"/api/agent/{run.run_id}/state", headers=self.headers).get_json()
            self.assertEqual(state["research_direction"], "Prioritize service ownership boundaries")
    def test_program_catalog_and_saved_profile_selection(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"REK_PROGRAMS_DIR": directory}):
            profile = EngagementProfile.for_target("example.com")
            profile.save(Path(directory) / "demo-profile.json")
            response = self.client.get("/api/programs", headers=self.headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json()["items"][0]["id"], "demo")
            detail = self.client.get("/api/programs/demo", headers=self.headers)
            self.assertEqual(detail.get_json()["target"], "example.com")
            run = web.Run("run-program", "example.com", "unused.db")
            with patch.object(web, "create_hunt", return_value=run) as create:
                started = self.client.post("/api/hunts", json={"program": "demo"}, headers=self.headers)
            self.assertEqual(started.status_code, 202)
            self.assertEqual(create.call_args.kwargs["profile"].target, "example.com")

    def test_run_settings_defaults_are_exposed_and_applied(self):
        payload = self.client.get("/api/settings", headers=self.headers).get_json()
        self.assertEqual(payload["bounds"]["workers"], [1, 16])
        self.assertIn("comprehensive", payload["executions"])
        run = web.Run("run-settings", "example.com", "unused.db")
        with patch.object(web, "create_hunt", return_value=run) as create:
            started = self.client.post(
                "/api/hunts",
                json={"target": "example.com", "settings": {"workers": 5, "adaptive": False, "execution": "passive"}},
                headers=self.headers,
            )
        self.assertEqual(started.status_code, 202)
        self.assertEqual(create.call_args.kwargs["overrides"], {"workers": 5, "adaptive": False})
        self.assertEqual(create.call_args.kwargs["profile"].execution.value, "passive")

    def test_run_settings_out_of_range_is_rejected_without_starting_work(self):
        with patch.object(web, "create_hunt") as create:
            response = self.client.post(
                "/api/hunts",
                json={"target": "example.com", "settings": {"workers": 999}},
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 400)
        create.assert_not_called()


class HuntCliTests(unittest.TestCase):
    def test_target_only_parser_defaults_to_dashboard_and_safe_workers(self):
        args = build_parser().parse_args(["hunt", "example.com"])
        self.assertEqual(args.target, "example.com")
        self.assertTrue(args.dashboard)
        self.assertEqual(args.autonomy, "turbo")
        self.assertEqual(args.workers, 3)
        args = build_parser().parse_args(["hunt", "example.com", "--no-dashboard"])
        self.assertFalse(args.dashboard)

    def test_profile_execution_and_resume_parser(self):
        args = build_parser().parse_args([
            "hunt", "--profile", "labs/local-profile.json", "--execution", "comprehensive",
            "--rate", "25", "--max-pages", "10", "--max-depth", "2", "--adaptive",
        ])
        self.assertIsNone(args.target)
        self.assertEqual(args.profile, "labs/local-profile.json")
        self.assertEqual(args.rate, 25)
        self.assertEqual(args.max_pages, 10)
        self.assertTrue(args.adaptive)
        resumed = build_parser().parse_args(["hunt", "--resume", "/private/run-directory"])
        self.assertEqual(resumed.resume, "/private/run-directory")

    def test_rek_main_exposes_hunt_without_legacy_scanner_imports(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            [sys.executable, str(root / "rek.py"), "hunt", "--help"],
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("authorized exact host", result.stdout)
        self.assertIn("--no-dashboard", result.stdout)


if __name__ == "__main__":
    unittest.main()
