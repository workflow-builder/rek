"""Integration tests for offline execution, browser proof and research context."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from rek_agent.artifacts import ArtifactStore
from rek_agent.class_validation import ClassValidator
from rek_agent.benchmark import run_benchmark
from rek_agent.technology import fingerprint, guidance
from rek_agent.http_client import ResearchHttpClient
from rek_agent.web_methods import WebMethodEngine
from rek_agent.safety import NoiseGovernor
from rek_agent.execution_gateway import ResearchExecutionGateway
from rek_agent.graph import KnowledgeGraph
from rek_agent.programs import EngagementProfile, ExecutionProfile
from rek_agent.research_context import ResearchContext
from rek_agent.safety import ApprovalGate, Budget, ScopeGate
from rek_agent.tools import RunContext, build_default_registry


def docker_image_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", "node:22-bookworm-slim"],
            capture_output=True, timeout=5,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class OfflineExecutionTests(unittest.TestCase):
    @unittest.skipUnless(docker_image_available(), "local offline Node image required")
    def test_model_script_runs_in_disposable_network_isolated_container(self):
        with tempfile.TemporaryDirectory() as directory:
            gateway = ResearchExecutionGateway(Path(directory) / "workspace", Path(directory) / "artifacts")
            registry = build_default_registry()
            graph = KnowledgeGraph(Path(directory) / "graph.db")
            self.addCleanup(graph.close)
            ctx = RunContext(
                graph=graph, scope=ScopeGate.from_entries(["example.com"]),
                approval=ApprovalGate(mode="turbo"), budget=Budget(max_tool_calls=5),
                execution_gateway=gateway,
            )
            written = registry.dispatch("write_research_script", {
                "name": "service-analysis-v1.js",
                "source": "console.log(JSON.stringify({proof:'network-isolated',routes:['/v1/user']}))",
            }, ctx)
            self.assertFalse(written["is_error"], written["content"])
            result = registry.dispatch("run_offline_script", {"name": "service-analysis-v1.js"}, ctx)
            self.assertFalse(result["is_error"], result["content"])
            content = result["content"]
            payload = json.loads(content[content.index("{"):content.rindex("}") + 1])
            self.assertEqual(payload["status"], "completed")
            self.assertEqual(payload["network"], "none")
            self.assertIn("network-isolated", payload["stdout"])
            status = registry.dispatch("execution_status", {}, ctx)
            self.assertIn("no host fallback", status["content"])


class ResearchContextTests(unittest.TestCase):
    def test_source_and_openapi_ingestion_are_bounded_and_scoped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.js").write_text(
                "const userRoute = '/v1/users/2';\n"
                "const authorization = 'Bearer should-be-redacted';\n"
            )
            (repo / ".env").write_text("SECRET=must-not-be-read")
            schema = root / "openapi.json"
            schema.write_text(json.dumps({
                "openapi": "3.1.0",
                "servers": [{"url": "https://example.com"}],
                "paths": {
                    "/v1/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}},
                    "/v1/blw/send-code": {"post": {}},
                    "/outside": {"get": {}},
                },
            }))
            profile = EngagementProfile(
                "https://example.com", ["example.com"], execution=ExecutionProfile.COMPREHENSIVE,
                source_repositories=[str(repo)],
                source={"api_schema_paths": [str(schema)]},
            )
            graph = KnowledgeGraph(root / "graph.db")
            self.addCleanup(graph.close)
            context = ResearchContext(profile, graph, ScopeGate.from_entries(["example.com"]))
            result = context.ingest()
            self.assertEqual(result["api_routes"], 3)
            self.assertEqual(result["files"], 1)
            endpoints = {asset["value"] for asset in graph.list_assets("endpoint")}
            self.assertIn("https://example.com/v1/users/{id}", endpoints)
            self.assertIn("https://example.com/v1/blw/send-code", endpoints)
            self.assertIn("https://example.com/outside", endpoints)
            search = context.search("userRoute")
            self.assertIn("/v1/users/2", search)
            self.assertIn("approved-source", search)
            secret = context.search("authorization")
            self.assertNotIn("should-be-redacted", secret)
            self.assertIn("<redacted>", secret)
            status = context.status()
            self.assertEqual(status["repositories"], 1)
            self.assertEqual(status["files"], 1)


class ClassValidatorTests(unittest.TestCase):
    def test_class_specific_verdicts_and_smuggling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            graph = KnowledgeGraph(root / "graph.db")
            self.addCleanup(graph.close)
            http = ResearchHttpClient(
                graph,
                ScopeGate.from_entries(["127.0.0.1"]),
                ArtifactStore(root / "artifacts"),
                NoiseGovernor("aggressive", requests_per_second=1_000_000, max_requests=10),
            )
            web = WebMethodEngine(graph, http)
            validator = ClassValidator(web)
            command = validator.command_error({}, {"url": "http://127.0.0.1/command"})
            self.assertEqual(command.verdict, "candidate")
            self.assertEqual(command.baseline_evidence_id, 1)
            self.assertEqual(command.test_evidence_id, 2)
            template = validator.template_injection({}, {"url": "http://127.0.0.1/template"})
            self.assertEqual(template.verdict, "candidate")
            self.assertEqual(template.test_evidence_id, 4)
            self.assertEqual(template.control_evidence_id, 5)
            xxe = validator.xxe({}, {"url": "http://127.0.0.1/xml"})
            self.assertEqual(xxe.verdict, "observation")
            self.assertEqual(xxe.test_evidence_id, 7)
            csrf = validator.csrf({}, {"url": "http://127.0.0.1/form"})
            self.assertEqual(csrf.verdict, "observation")
            self.assertEqual(csrf.test_evidence_id, 8)
            cache = validator.cache({}, {"url": "http://127.0.0.1/cache"})
            self.assertEqual(cache.verdict, "candidate")
            self.assertEqual(cache.baseline_evidence_id, 9)
            self.assertEqual(cache.test_evidence_id, 10)
            upload = validator.upload({}, {"url": "http://127.0.0.1/upload"})
            self.assertEqual(upload.verdict, "observation")
            self.assertEqual(upload.test_evidence_id, 11)
            smuggling = validator.smuggling({}, {"url": "http://127.0.0.1/smuggle"})
            self.assertEqual(smuggling.verdict, "candidate")
            self.assertTrue(smuggling.test_evidence_id)
            registry = build_default_registry()
            ctx = RunContext(
                graph=graph, scope=ScopeGate.from_entries(["127.0.0.1"]),
                approval=ApprovalGate(mode="turbo"), budget=Budget(max_tool_calls=5),
                research_http=http, web_methods=web,
            )
            tool_result = registry.dispatch("class_experiment", {"kind": "smuggling", "url": "http://127.0.0.1/smuggle"}, ctx)
            self.assertFalse(tool_result["is_error"], tool_result["content"])
            self.assertIn("candidate", tool_result["content"])


class BenchmarkTests(unittest.TestCase):
    def test_offline_benchmark_scores_all_class_fixtures(self):
        result = run_benchmark()
        self.assertEqual(result["true_positives"], 4)
        self.assertEqual(result["true_negatives"], 3)
        self.assertEqual(result["false_positives"], 0)
        self.assertEqual(result["false_negatives"], 0)
        self.assertEqual(result["precision"], 1.0)
        self.assertEqual(result["recall"], 1.0)
        self.assertEqual(result["accuracy"], 1.0)
        self.assertEqual(len(result["cases"]), 7)
        self.assertIn("loopback", result["network"])


class TechnologyTests(unittest.TestCase):
    def test_stack_evidence_changes_research_guidance(self):
        technologies = fingerprint(
            {"Server": "cloudflare", "CF-Ray": "synthetic"},
            "<html><script src='/_next/static/chunks/main.js'></script><div id='__NEXT_DATA__'></div></html>",
            "https://example.com/app",
        )
        self.assertIn("nextjs", technologies)
        self.assertIn("react", technologies)
        self.assertIn("cloudflare", technologies)
        advice = guidance(technologies)
        self.assertTrue(any("source maps" in item for item in advice))
        self.assertTrue(any("edge-403" in item for item in advice))
        java = fingerprint({"Set-Cookie": "JSESSIONID=synthetic"}, "<form/>")
        self.assertIn("java-spring", java)
        self.assertTrue(any("controller/API" in item for item in guidance(java)))


if __name__ == "__main__":
    unittest.main()
