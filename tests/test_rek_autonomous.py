"""Autonomous research, console model configuration and collaboration tests."""
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from werkzeug.serving import make_server

from labs.rek_lab import create_app
from rek_agent.agent import AgentResult
from rek_agent.config import AgentConfig
from rek_agent.engine import EngineConfig, ResearchEngine
from rek_agent.model_runtime import configure
from rek_agent.programs import EngagementProfile, ExecutionProfile, RatePolicy
from rek_agent.providers import LLMResponse
from rek_agent.recon import ReconResult
from rek_agent.safety import ApprovalGate, Budget, BudgetExceeded, NoiseGovernor
from rek_agent.tools import RunContext, build_default_registry


class ScriptClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.config = SimpleNamespace(
            resolve_chain=lambda: [SimpleNamespace(model="scripted-research-model")]
        )
        self.total_input_tokens = 0
        self.total_output_tokens = 0

    def chat(self, system, messages, tools):
        self.total_input_tokens += 5
        self.total_output_tokens += 5
        return self.responses.pop(0)


class ModelConfigurationTests(unittest.TestCase):
    def test_local_discovery_and_remote_keys_stay_in_memory(self):
        with patch.dict(os.environ, {}, clear=True), \
                patch("rek_agent.model_runtime.local_models", return_value=["qwen-test"]), \
                patch.object(AgentConfig, "save", side_effect=AssertionError("config must not be saved")):
            selected = configure({"profile": "local"})
            self.assertEqual(selected["active"][0]["model"], "qwen-test")
            self.assertEqual(os.environ["REK_LLM_PROVIDER"], "ollama")

            selected = configure({
                "profile": "openrouter", "model": "synthetic-model", "api_key": "synthetic-secret",
            })
            self.assertEqual(selected["active"][0]["model"], "synthetic-model")
            self.assertTrue(selected["active"][0]["has_key"])
            self.assertEqual(os.environ["OPENROUTER_API_KEY"], "synthetic-secret")
            self.assertNotIn("synthetic-secret", str(selected))

    def test_remote_provider_requires_key(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                configure({"profile": "openai", "model": "synthetic-model"})


class AutonomousEngineTests(unittest.TestCase):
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
        )

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_model_worker_runs_real_structured_experiment(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        client = ScriptClient([
            LLMResponse(tool_calls=[{
                "id": "experiment-1", "name": "web_experiment",
                "input": {"kind": "redirect", "url": self.base + "/vuln/redirect", "parameter": "next"},
            }]),
            LLMResponse(text="The supplied external destination appears in Location; candidate recorded."),
        ])
        with patch("rek_agent.providers.LLMClient", return_value=client):
            intent = engine._queue_intent(
                "autonomous-researcher", "client-side-security",
                {"url": self.base + "/vuln/redirect", "objective": "Validate only the observed redirect parameter."},
            )
            engine._drain()
        self.assertEqual(engine.queue.get_intent(intent).state, "completed")
        findings = engine.graph.list_findings()
        self.assertTrue(any(finding["root_cause"] == "unvalidated-redirect-target" for finding in findings))
        self.assertTrue(all(finding["evidence_id"] for finding in findings))
        engine.close()

    def test_candidate_triggers_independent_challenger_and_shared_events(self):
        class Planner:
            def __init__(self):
                self.calls = 0

            def propose(self, engine):
                self.calls += 1
                if self.calls > 1:
                    return []
                return [{
                    "role": "autonomous-researcher", "skill": "web-app-mapping",
                    "goal": {"url": "http://127.0.0.1", "objective": "Investigate the observed route.", "hypothesis": "The observed route has an attacker-influenced redirect boundary."},
                    "rationale": "A concrete route requires a focused hypothesis.", "priority": 8,
                }]

        class Researcher:
            def __init__(self, graph, client, **kwargs):
                self.graph = graph
                self.client = client

            def run(self, objective):
                evidence_id = None
                if "Independently challenge" not in objective:
                    engine = ResearchEngineHolder.current
                    evidence_id = engine.http.recorder.record_http(
                        method="GET", url="http://127.0.0.1/synthetic",
                        request_headers={}, request_body=b"", status=200,
                        final_url="http://127.0.0.1/synthetic", response_headers={},
                        response_body=b"synthetic-marker", elapsed_ms=1,
                    )
                    self.graph.add_finding(
                        "Synthetic research candidate", "low", evidence="synthetic-marker",
                        evidence_id=evidence_id, agent_id="researcher", task_id="synthetic-task",
                    )
                return AgentResult(
                    goal=objective, final_text="Evidence and competing explanation reviewed.",
                    turns=1, findings=[], input_tokens=5, output_tokens=5,
                )

        class ResearchEngineHolder:
            current = None

        engine = ResearchEngine.create(
            self.profile, self.tmp.name, EngineConfig(workers=1, adaptive=True, research_rounds=3),
            planner=Planner(),
        )
        ResearchEngineHolder.current = engine
        engine.recon.crawl = Mock(return_value=ReconResult([], [], [], []))
        events = []
        engine.on_event = lambda kind, data: events.append(kind)
        with patch("rek_agent.agent.AdaptiveAgent", Researcher):
            report = engine.run()
        roles = {task["role"] for task in report["tasks"]}
        self.assertIn("autonomous-researcher", roles)
        self.assertIn("evidence-challenger", roles)
        self.assertIn("research_plan", events)
        self.assertIn("competition", events)
        self.assertIn("research_result", events)
        self.assertTrue(any("Independent challenge result" in fact["content"] for fact in engine.graph.list_facts()))
        agent_ids = [agent["id"] for agent in engine.graph.list_agents()]
        self.assertEqual(len(agent_ids), len(set(agent_ids)))
        self.assertGreaterEqual(len(engine.graph.list_hypotheses()), 2)
        self.assertTrue(all(item["task_id"] for item in engine.graph.list_experiments()))
        engine.close()

    def test_multiple_scope_entries_seed_application_mapping(self):
        profile = EngagementProfile(
            self.base, ["127.0.0.1", "example.com"], execution=ExecutionProfile.COMPREHENSIVE,
            rate=RatePolicy(requests_per_second=100, concurrency=2),
        )
        engine = ResearchEngine.create(profile, self.tmp.name, EngineConfig(workers=1, max_hosts=5))
        engine.recon.crawl = Mock(return_value=ReconResult([], [], [], []))
        report = engine.run()
        goals = [task["goal"] for task in report["tasks"] if task["role"] == "surface-mapper"]
        self.assertEqual(len(goals), 2)
        self.assertTrue(any("example.com" in goal for goal in goals))
        engine.close()
    def test_independent_validators_reproduce_controls_without_self_promotion(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        outcomes = [
            engine.methods.reflected_xss(self.base + "/vuln/search", task_id="xss-source"),
            engine.methods.sql_error(self.base + "/vuln/search", task_id="sql-source"),
            engine.methods.open_redirect(self.base + "/vuln/redirect", task_id="redirect-source"),
            engine.methods.cors(self.base + "/vuln/cors", task_id="cors-source"),
        ]
        result = json.loads(engine._review_evidence("independent-validator", "validation-task"))
        self.assertEqual(result["reproduced"], 4)
        self.assertEqual(result["rejected_quotes"], 0)
        for outcome in outcomes:
            finding = engine.graph.get_finding(outcome.finding_id)
            self.assertEqual(finding["status"], "needs_review")
            self.assertEqual(finding["verification"], "unverified")
        validations = [
            item for item in engine.graph.list_experiments()
            if item["name"].startswith("independent-validation-finding-")
        ]
        self.assertEqual(len(validations), 4)
        self.assertTrue(all(item["verdict"] == "reproduced" for item in validations))
        self.assertTrue(all(item["test_evidence_id"] for item in validations))
        engine.close()

    def test_full_autonomous_loop_uses_real_experiment_and_validation(self):
        lab_base = self.base

        class Planner:
            def __init__(self):
                self.calls = 0

            def propose(self, engine):
                self.calls += 1
                if self.calls > 1:
                    return []
                return [{
                    "role": "autonomous-researcher", "skill": "web-app-mapping",
                    "goal": {
                        "url": lab_base + "/vuln/redirect", "parameter": "next",
                        "objective": "Test whether the observed next parameter controls an external redirect.",
                        "hypothesis": "The next parameter accepts an attacker-controlled external destination.",
                        "experiment": "external-redirect-differential",
                    },
                    "rationale": "Recon observed a redirect parameter on this exact route.",
                    "competition_group": "redirect-hypothesis", "priority": 20,
                }]

        class LabModel:
            def __init__(self):
                self.total_input_tokens = 0
                self.total_output_tokens = 0
                self.config = SimpleNamespace(
                    resolve_chain=lambda: [SimpleNamespace(model="scripted-lab-model")]
                )

            def chat(self, system, messages, tools):
                self.total_input_tokens += 10
                self.total_output_tokens += 5
                if "Role: evidence-challenger" in system:
                    return LLMResponse(text="The captured Location and same-origin control require deterministic comparison.")
                if len(messages) == 1:
                    return LLMResponse(tool_calls=[{
                        "id": "lab-experiment", "name": "web_experiment",
                        "input": {
                            "kind": "redirect", "url": lab_base + "/vuln/redirect", "parameter": "next",
                        },
                    }])
                return LLMResponse(text="The external Location was captured; independent reproduction is required.")

        engine = ResearchEngine.create(
            self.profile, self.tmp.name,
            EngineConfig(workers=1, adaptive=True, research_rounds=3, max_pages=5, max_depth=1),
            planner=Planner(),
        )
        events = []
        engine.on_event = lambda kind, data: events.append((kind, data))
        with patch("rek_agent.providers.LLMClient", side_effect=lambda *args, **kwargs: LabModel()):
            report = engine.run()
        kinds = {kind for kind, _ in events}
        self.assertIn("research_plan", kinds)
        self.assertIn("competition", kinds)
        self.assertIn("validation", kinds)
        self.assertTrue(any(task["role"] == "autonomous-researcher" and task["status"] == "completed" for task in report["tasks"]))
        self.assertFalse({task["role"] for task in report["tasks"]} & engine.METHOD_ROLES)
        self.assertTrue(any(item["verdict"] == "reproduced" for item in report["experiments"]))
        self.assertGreater(report["summary"]["hypotheses"], 0)
        self.assertFalse(any(task["status"] == "failed" for task in report["tasks"]))
        redirect_assets = [
            item for item in report["coverage"]
            if "/vuln/redirect" in item["value"] and item["type"] == "endpoint"
        ]
        self.assertTrue(redirect_assets)
        self.assertTrue(any(item["state"] == "tested" for item in redirect_assets))
        engine.close()

    def test_adaptive_planner_rejects_checklists_and_generic_objectives(self):
        lab_base = self.base

        class Planner:
            def propose(self, engine):
                return [
                    {"role": "xss-reviewer", "skill": "client-side-security", "goal": {"url": lab_base + "/vuln/search"}, "rationale": "Checklist probe"},
                    {"role": "autonomous-researcher", "skill": "web-app-mapping", "goal": {"url": lab_base + "/vuln/search", "objective": "Investigate this endpoint without a clear hypothesis."}, "rationale": "Generic objective"},
                ]

        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1, adaptive=True), planner=Planner())
        engine._new_run()
        engine.graph.add_asset("app", self.base, {"source": "test"})
        self.assertEqual(engine._adaptive_plan(), 0)
        self.assertEqual(engine.graph.list_tasks(), [])
        rejected = [event for event in engine.graph.list_events() if event["kind"] == "planner_rejected"]
        self.assertEqual(len(rejected), 2)
        engine.close()

    def test_adaptive_planner_accepts_observed_deterministic_roles_and_rejects_invented_values(self):
        lab_base = self.base

        class Planner:
            def propose(self, engine):
                return [
                    {
                        "role": "autonomous-researcher", "skill": "web-app-mapping",
                        "goal": {
                            "url": lab_base + "/vuln/redirect?next=https://attacker.invalid/",
                            "parameter": "next",
                            "objective": "Test whether the observed next parameter controls an external redirect.",
                            "hypothesis": "The next parameter accepts an attacker-controlled external destination.",
                        },
                        "rationale": "Recon observed the next query parameter on this exact redirect route.",
                    },
                    {
                        "role": "redirect-reviewer", "skill": "client-side-security",
                        "goal": {"url": lab_base + "/vuln/redirect", "parameter": "next"},
                        "rationale": "Recon observed the next query parameter on this exact redirect route.",
                    },
                    {
                        "role": "cors-reviewer", "skill": "api-recon",
                        "goal": {"url": lab_base + "/vuln/cors"},
                        "rationale": "Observed script traffic calls the CORS endpoint with browser fetches.",
                    },
                ]

        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1, adaptive=True), planner=Planner())
        engine._new_run()
        engine.graph.add_asset(
            "endpoint", lab_base + "/vuln/redirect?next=/",
            {"source": "crawler", "methods": ["GET"], "parameters": ["next"]},
        )
        engine.graph.add_asset(
            "endpoint", lab_base + "/vuln/cors",
            {"source": "crawler", "methods": ["GET"]},
        )
        self.assertEqual(engine._adaptive_plan(), 2)
        roles = {task["role"] for task in engine.graph.list_tasks()}
        self.assertEqual(roles, {"redirect-reviewer", "cors-reviewer"})
        rejected = [event for event in engine.graph.list_events() if event["kind"] == "planner_rejected"]
        self.assertEqual(len(rejected), 1)
        self.assertIn("value was not observed", rejected[0]["data"])
        engine.close()

    def test_adaptive_planner_rejects_fabricated_paths_generic_hypotheses_and_unbacked_challengers(self):
        lab_base = self.base

        class Planner:
            def propose(self, engine):
                return [
                    {
                        "role": "autonomous-researcher", "skill": "web-app-mapping",
                        "goal": {
                            "url": lab_base + "/membership/nonexistent",
                            "objective": "Verify arbitrary route handling",
                            "hypothesis": "This endpoint returns 404 when accessing non-existent routes.",
                        },
                        "rationale": "A JavaScript route was observed in the bundle.",
                    },
                    {
                        "role": "autonomous-researcher", "skill": "web-app-mapping",
                        "goal": {
                            "url": lab_base + "/vuln/cors",
                            "objective": "Verify unauthenticated access to the CORS endpoint",
                            "hypothesis": "This endpoint returns 403 Forbidden when accessed without authentication.",
                        },
                        "rationale": "Observed script traffic calls the CORS endpoint with browser fetches.",
                    },
                    {
                        "role": "evidence-challenger", "skill": "finding-evidence",
                        "goal": {
                            "url": lab_base + "/vuln/cors",
                            "objective": "Identify sensitive data in the public CORS response",
                            "hypothesis": "This endpoint exposes credentials or tenant-specific secrets.",
                        },
                        "rationale": "Observed script traffic calls the CORS endpoint with browser fetches.",
                    },
                ]

        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1, adaptive=True), planner=Planner())
        engine._new_run()
        engine.graph.add_asset(
            "endpoint", lab_base + "/vuln/cors",
            {"source": "crawler", "methods": ["GET"]},
        )
        self.assertEqual(engine._adaptive_plan(), 0)
        self.assertEqual(engine.graph.list_tasks(), [])
        rejected = [event["data"] for event in engine.graph.list_events() if event["kind"] == "planner_rejected"]
        self.assertEqual(len(rejected), 3)
        reasons = " ".join(rejected)
        self.assertIn("observed endpoint or application route", reasons)
        self.assertIn("expected status behavior", reasons)
        self.assertIn("finding_id or competition_group", reasons)
        engine.close()

    def test_javascript_analysis_feeds_service_map_without_spraying(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        registry = build_default_registry()
        ctx = RunContext(
            graph=engine.graph, scope=engine.scope, approval=ApprovalGate(mode="turbo"),
            budget=Budget(max_tool_calls=10), workdir=self.tmp.name,
            governor=engine.governor, research_http=engine.http, web_methods=engine.methods,
        )
        result = engine._tool_payload(registry.dispatch(
            "analyze_javascript", {"url": self.base + "/static/app.js"}, ctx,
        ))
        self.assertEqual(result["credential_shaped_pattern_families"], 1)
        self.assertTrue(any("/vuln/users/2" in item["url"] for item in result["endpoints"]))
        engine.graph.add_asset(
            "endpoint", self.base + "/en/az?orderBy=rek<xss12345>",
            {"source": "experiment", "methods": ["GET"]},
        )
        engine.graph.add_asset(
            "endpoint", self.base + "/v1/blw/send-code",
            {"source": "javascript", "methods": ["POST"]},
        )
        service_map = engine._service_map_data()
        all_endpoints = [item for service in service_map["services"] for item in service["endpoints"]]
        self.assertFalse(any("rek<xss" in item["url"] for item in all_endpoints))
        self.assertFalse(any("send-code" in item["statement"] for item in service_map["hypotheses"]))
        self.assertTrue(any(item["kind"] == "authorization-boundary" for item in service_map["hypotheses"]))
        self.assertEqual(engine.graph.summary()["findings"], 0)
        engine.close()

    def test_negative_experiment_is_not_repeated(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        goal = {"url": self.base + "/secure/redirect", "parameter": "next"}
        first = engine._queue_intent("redirect-reviewer", "client-side-security", goal)
        engine._drain()
        second = engine._queue_intent("redirect-reviewer", "client-side-security", goal)
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertEqual(engine.graph.summary()["findings"], 0)
        self.assertTrue(any(
            event["kind"] == "negative_result_reused" for event in engine.graph.list_events()
        ))
        engine.close()

    def test_conflicting_experiments_trigger_competition_debrief(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        for name, path in (("positive", "/vuln/redirect"), ("negative", "/secure/redirect")):
            engine._queue_intent(
                "redirect-reviewer", "client-side-security", {
                    "url": self.base + path, "parameter": "next",
                    "competition_group": "redirect-control-group",
                    "hypothesis": f"The {name} route permits an external redirect.",
                    "rationale": "Competing controls must be compared independently.",
                },
            )
        engine._drain()
        events = []
        engine.on_event = lambda kind, data: events.append((kind, data))
        queued = engine._debrief_competitions()
        self.assertEqual(queued, 1)
        self.assertIn("coordinator_debrief", {kind for kind, _ in events})
        challenges = [
            intent for intent in engine.queue.list_intents(engine.run_id)
            if intent.role == "evidence-challenger"
        ]
        self.assertEqual(len(challenges), 1)
        self.assertIn("contradictory experiments", challenges[0].goal)
        hypotheses = {
            item["statement"]: item["status"] for item in engine.graph.list_hypotheses()
        }
        self.assertIn("supported", hypotheses.values())
        self.assertIn("contradicted", hypotheses.values())
        engine.close()

    def test_secure_controls_do_not_become_validation_candidates(self):
        engine = ResearchEngine.create(self.profile, self.tmp.name, EngineConfig(workers=1))
        engine._new_run()
        outcomes = [
            engine.methods.reflected_xss(self.base + "/secure/search"),
            engine.methods.sql_error(self.base + "/secure/search"),
            engine.methods.open_redirect(self.base + "/secure/redirect"),
            engine.methods.cors(self.base + "/secure/cors"),
        ]
        self.assertFalse(any(item.finding_id for item in outcomes))
        result = json.loads(engine._review_evidence("independent-validator", "validation-task"))
        self.assertEqual(result["reproduced"], 0)
        self.assertEqual(engine.graph.summary()["findings"], 0)
        engine.close()

    def test_aggregate_request_budget_is_shared(self):
        governor = NoiseGovernor("aggressive", requests_per_second=1_000_000, max_requests=2)
        governor.wait("https://one.example")
        governor.wait("https://two.example")
        with self.assertRaises(BudgetExceeded):
            governor.wait("https://three.example")


if __name__ == "__main__":
    unittest.main()
