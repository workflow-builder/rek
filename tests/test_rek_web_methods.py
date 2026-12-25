"""Positive and true-negative methodology tests on the loopback lab."""
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from werkzeug.serving import make_server

from labs.rek_lab import create_app
from rek_agent.artifacts import ArtifactStore
from rek_agent.experiments import Verdict
from rek_agent.graph import KnowledgeGraph
from rek_agent.http_client import ResearchHttpClient
from rek_agent.programs import IdentityContext
from rek_agent.safety import ScopeGate
from rek_agent.web_methods import WebMethodEngine


class WebMethodIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = make_server("127.0.0.1", 0, create_app(), threaded=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.graph = KnowledgeGraph(Path(self.tmp.name) / "methods.db")
        self.addCleanup(self.graph.close)
        self.http = ResearchHttpClient(
            self.graph, ScopeGate.from_entries(["127.0.0.1"]),
            ArtifactStore(Path(self.tmp.name) / "artifacts"), governor=Mock(),
        )
        self.methods = WebMethodEngine(self.graph, self.http)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_vulnerable_external_methods_produce_evidence_candidates(self):
        outcomes = {
            "xss": self.methods.reflected_xss(self.base + "/vuln/search"),
            "sqli": self.methods.sql_error(self.base + "/vuln/search"),
            "redirect": self.methods.open_redirect(self.base + "/vuln/redirect"),
            "cors": self.methods.cors(self.base + "/vuln/cors"),
        }
        self.assertTrue(all(item.assessment.verdict == Verdict.CANDIDATE for item in outcomes.values()))
        self.assertEqual(len({item.finding_id for item in outcomes.values()}), 4)
        for item in outcomes.values():
            finding = self.graph.get_finding(item.finding_id)
            self.assertEqual(finding["status"], "candidate")
            self.assertIsNotNone(finding["evidence_id"])
            self.assertIn("reproduction", finding["detail"])

    def test_secure_external_controls_do_not_create_candidates(self):
        outcomes = [
            self.methods.reflected_xss(self.base + "/secure/search"),
            self.methods.sql_error(self.base + "/secure/search"),
            self.methods.open_redirect(self.base + "/secure/redirect"),
            self.methods.cors(self.base + "/secure/cors"),
        ]
        self.assertEqual([item.assessment.verdict for item in outcomes], [
            Verdict.OBSERVATION, Verdict.NEGATIVE, Verdict.NEGATIVE, Verdict.NEGATIVE,
        ])
        self.assertEqual(self.graph.summary()["findings"], 0)
        negative = [event for event in self.graph.list_events() if event["kind"] == "negative_result"]
        self.assertEqual(len(negative), 3)

    def test_idor_positive_and_secure_control(self):
        owner = IdentityContext("owner", headers_env="REK_LAB_OWNER")
        other = IdentityContext("other", headers_env="REK_LAB_OTHER")
        with patch.dict(os.environ, {"REK_LAB_OWNER": '{"X-User-Id":"2"}', "REK_LAB_OTHER": '{"X-User-Id":"1"}'}):
            vulnerable = self.methods.idor(
                self.base + "/vuln/users/2", owner, other, ["bob@synthetic.rek"],
            )
            secure = self.methods.idor(
                self.base + "/secure/users/2", owner, other, ["bob@synthetic.rek"],
            )
        self.assertEqual(vulnerable.assessment.verdict, Verdict.CANDIDATE)
        self.assertEqual(vulnerable.assessment.severity, "high")
        self.assertEqual(secure.assessment.verdict, Verdict.NEGATIVE)
        self.assertEqual(len(self.graph.list_findings()), 1)

    def test_repeated_candidate_is_linked_as_exact_duplicate(self):
        first = self.methods.open_redirect(self.base + "/vuln/redirect")
        second = self.methods.open_redirect(self.base + "/vuln/redirect")
        self.assertEqual(second.assessment.verdict, Verdict.CANDIDATE)
        self.assertEqual(second.duplicate_of, first.finding_id)
        duplicate = self.graph.get_finding(second.finding_id)
        self.assertEqual(duplicate["status"], "duplicate")
        self.assertEqual(duplicate["duplicate_of"], first.finding_id)
        self.assertTrue(self.methods.dedup.clusters())

    def test_header_findings_remain_observations(self):
        outcomes = self.methods.security_headers(self.base + "/")
        self.assertTrue(outcomes)
        self.assertTrue(all(item.assessment.verdict == Verdict.OBSERVATION for item in outcomes))
        self.assertEqual(self.graph.summary()["findings"], 0)


if __name__ == "__main__":
    unittest.main()
