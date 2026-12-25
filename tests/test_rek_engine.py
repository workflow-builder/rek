"""Full durable research-engine evaluation on the synthetic loopback lab."""
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from werkzeug.serving import make_server

from labs.rek_lab import create_app
from rek_agent.engine import EngineConfig, ResearchEngine
from rek_agent.programs import EngagementProfile, ExecutionProfile, IdentityContext, RatePolicy
from rek_agent.recon import ReconResult


class ResearchEngineIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = make_server("127.0.0.1", 0, create_app(), threaded=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.profile = EngagementProfile(
            self.base, ["127.0.0.1"], execution=ExecutionProfile.COMPREHENSIVE,
            rate=RatePolicy(requests_per_second=100, concurrency=2),
            identities=[
                IdentityContext("alice", objects=["1"], headers_env="REK_ENGINE_ALICE"),
                IdentityContext("bob", objects=["2"], headers_env="REK_ENGINE_BOB"),
            ],
        )
        self.environment = {
            "REK_ENGINE_ALICE": '{"X-User-Id":"1"}',
            "REK_ENGINE_BOB": '{"X-User-Id":"2"}',
        }

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_complete_run_and_idempotent_resume(self):
        with patch.dict(os.environ, self.environment):
            engine = ResearchEngine.create(
                self.profile, self.tmp.name,
                EngineConfig(workers=2, max_pages=20, max_depth=2),
            )
            events = []
            engine.on_event = lambda kind, data: events.append((kind, data))
            report = engine.run()
            run_dir = engine.run_dir
            first_tasks = engine.graph.list_tasks()
            roles = {task["role"] for task in first_tasks}
            self.assertIn("surface-mapper", roles)
            self.assertIn("xss-reviewer", roles)
            self.assertIn("injection-reviewer", roles)
            self.assertIn("redirect-reviewer", roles)
            self.assertIn("cors-reviewer", roles)
            self.assertIn("authorization-worker", roles)
            self.assertIn("evidence-reviewer", roles)
            self.assertIn("reporter", roles)
            findings = engine.graph.list_findings()
            self.assertGreaterEqual(len(findings), 5)
            statuses = {finding["status"] for finding in findings}
            self.assertIn("needs_review", statuses)
            self.assertNotIn("rejected", statuses)
            self.assertGreater(report["summary"]["exchanges"], 20)
            self.assertTrue((run_dir / "report.json").is_file())
            self.assertTrue((run_dir / "report.md").is_file())
            self.assertEqual(json.loads((run_dir / "report.json").read_text())["stopped_reason"], "completed")
            self.assertIn("Hypothesis and experiment ledger", (run_dir / "report.md").read_text())
            self.assertFalse(any(task["status"] == "failed" for task in first_tasks))
            engine.close()

            resumed = ResearchEngine(self.profile, run_dir, EngineConfig(workers=2))
            resumed.run()
            self.assertEqual(len(resumed.graph.list_tasks()), len(first_tasks))
            self.assertEqual(resumed.queue.run_snapshot(resumed.run_id)["state"], "completed")
            resumed.close()
        kinds = {kind for kind, _ in events}
        self.assertIn("agent_started", kinds)
        self.assertIn("agent_finished", kinds)
        self.assertIn("swarm_end", kinds)

    def test_precreated_run_still_schedules_initial_recon(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        engine.recon.crawl = Mock(return_value=ReconResult([], [], [], []))
        engine.run()
        roles = {task["role"] for task in engine.graph.list_tasks()}
        self.assertIn("surface-mapper", roles)
        self.assertTrue(engine.recon.crawl.called)
        engine.close()

    def test_real_tool_execution_inside_run(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        intent = engine._queue_intent("tool-executor", "python-runtime", {
            "argv": [sys.executable, "-c", "print('synthetic-runtime')"],
            "tool_name": "python-test",
        })
        engine._drain()
        result = json.loads(engine.queue.get_intent(intent).result)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["stdout"].strip(), "synthetic-runtime")
        self.assertEqual(result["tool_name"], "python-test")
        engine.close()


if __name__ == "__main__":
    unittest.main()
