"""End-to-end recon tests against the synthetic loopback lab."""
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock

from werkzeug.serving import make_server

from labs.rek_lab import create_app
from rek_agent.artifacts import ArtifactStore
from rek_agent.graph import KnowledgeGraph
from rek_agent.http_client import ResearchHttpClient
from rek_agent.recon import ReconEngine
from rek_agent.safety import ScopeGate


class ReconIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = make_server("127.0.0.1", 0, create_app(), threaded=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.graph = KnowledgeGraph(Path(self.tmp.name) / "recon.db")
        self.addCleanup(self.graph.close)
        self.http = ResearchHttpClient(
            self.graph, ScopeGate.from_entries(["127.0.0.1"]),
            ArtifactStore(Path(self.tmp.name) / "artifacts"), governor=Mock(),
        )
        self.engine = ReconEngine(self.graph, self.http)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_crawl_discovers_assets_schema_and_secret_evidence(self):
        result = self.engine.crawl(self.base + "/", max_pages=20, max_depth=2)
        self.assertGreaterEqual(len(result.pages), 7)
        self.assertEqual(result.pages[0].title, "REK Synthetic Lab")
        self.assertIn(self.base + "/static/app.js", result.scripts)
        self.assertIn(self.base + "/api/schema", result.endpoints)
        self.assertIn(self.base + "/vuln/search", result.endpoints)
        self.assertIn(self.base + "/vuln/users/{id}", result.endpoints)
        self.assertEqual(len(result.candidates), 1)
        finding = self.graph.get_finding(result.candidates[0])
        self.assertEqual(finding["evidence"], "sk_live_synthetic_not_real")
        self.assertIn(b"sk_live_synthetic_not_real", self.http.recorder.response_body(finding["evidence_id"]))
        types = {asset["type"] for asset in self.graph.list_assets()}
        self.assertIn("app", types)
        self.assertIn("endpoint", types)
        self.assertGreater(self.graph.summary()["facts"], 5)


if __name__ == "__main__":
    unittest.main()
