import json
import tempfile
import unittest
from pathlib import Path

from rek_agent.artifacts import ArtifactStore, EvidenceRecorder
from rek_agent.graph import KnowledgeGraph
from rek_agent.reporting import MarkdownReporter


class ReportingTests(unittest.TestCase):
    def test_markdown_has_reproduction_evidence_and_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            graph = KnowledgeGraph(Path(directory) / "report.db")
            store = ArtifactStore(Path(directory) / "artifacts")
            recorder = EvidenceRecorder(graph, store)
            asset = graph.add_asset("app", "https://example.com")
            evidence = recorder.record_http(
                method="GET", url="https://example.com/script.js", request_headers={},
                request_body=b"", status=200, final_url="https://example.com/script.js",
                response_headers={"Content-Type": "application/javascript"},
                response_body=b"const key='sk_live_synthetic_not_real';", elapsed_ms=1,
            )
            finding = graph.add_finding(
                "Synthetic exposed credential", "high",
                detail=json.dumps({
                    "description": "A synthetic credential-shaped value is public.",
                    "reproduction": ["Fetch the public script.", "Compare the captured literal value."],
                    "impact": "Potential credential exposure; do not use the value.",
                    "limitations": "Ownership and privileges are not established.",
                    "remediation": "Remove and rotate the affected credential.",
                }),
                evidence="sk_live_synthetic_not_real", evidence_id=evidence, asset_id=asset,
            )
            graph.add_task("task-1", "run-1", "js-analyst", "js-secrets-triage", "synthetic", asset)
            graph.update_task("task-1", "completed")
            reporter = MarkdownReporter(graph, store)
            document = reporter.build("example.com", "run-1")
            self.assertIn("### 1. Synthetic exposed credential", document)
            self.assertIn("Fetch the public script.", document)
            self.assertNotIn("sk_live_synthetic_not_real", document)
            self.assertIn("<redacted>", document)
            self.assertIn("Ownership and privileges are not established.", document)
            output = reporter.write(Path(directory) / "report.md", "example.com", "run-1")
            self.assertTrue(output.is_file())
            with self.assertRaises(ValueError):
                reporter.write(output, "example.com", "run-1")
            graph.close()


if __name__ == "__main__":
    unittest.main()
