import json
import unittest

from rek_agent.planning import ModelPlanner, planner_state
from rek_agent.providers import LLMResponse


class FakeClient:
    def __init__(self, text):
        self.text = text
        self.total_input_tokens = 0
        self.total_output_tokens = 0

    def chat(self, system, messages, tools):
        return LLMResponse(text=self.text)


class FakeEngine:
    def snapshot(self):
        return {"target": "example.com", "assets": [], "coverage": [], "tasks": [], "findings": []}


class LargeEngine:
    def snapshot(self):
        services = [
            {
                "origin": f"https://s{index}.example.com", "asset_count": 100, "route_count": 100,
                "technologies": ["react", "cloudflare"],
                "endpoints": [
                    {
                        "asset_id": index * 10 + endpoint,
                        "url": f"https://s{index}.example.com/api/observed/{endpoint}?" + "x" * 200,
                        "route": f"/api/observed/{endpoint}", "methods": ["GET"],
                        "source": "javascript", "parameters": ["id"],
                    }
                    for endpoint in range(10)
                ],
            }
            for index in range(40)
        ]
        return {
            "target": "https://example.com",
            "operator_goals": "Focus on authorization boundaries",
            "assets": [{"id": index, "value": f"https://s{index}.example.com", "type": "app"} for index in range(200)],
            "coverage": [
                {"id": index, "value": f"https://s{index}.example.com", "type": "app", "state": "untested"}
                for index in range(200)
            ],
            "tasks": [
                {"role": "autonomous-researcher", "skill": "web-app-mapping", "status": "completed",
                 "goal": json.dumps({"url": f"https://example.com/{index}", "objective": "x" * 1000}),
                 "result": "evidence " * 500}
                for index in range(200)
            ],
            "findings": [],
            "facts": [{"source": "experiment", "content": f"fact {index} " + "detail " * 200} for index in range(200)],
            "hypotheses": [
                {"statement": f"hypothesis {index} " + "statement " * 200, "status": "contradicted",
                 "rationale": "rationale " * 100, "source": "planner"}
                for index in range(200)
            ],
            "experiments": [
                {"name": f"experiment-{index}", "kind": "autonomous-researcher", "status": "completed",
                 "verdict": "negative", "rationale": "rationale " * 100}
                for index in range(200)
            ],
            "service_map": {
                "services": services,
                "hypotheses": [
                    {"statement": f"question {index} " + "statement " * 200, "kind": "authorization-boundary",
                     "url": f"https://s{index}.example.com/api/observed/1", "service": "https://s1.example.com",
                     "research_value": 90}
                    for index in range(120)
                ],
                "technologies": ["react", "cloudflare"],
                "technology_guidance": ["SPA: inspect source maps and service clients."],
                "generated_urls_excluded": True,
                "state_changing_routes_excluded": True,
            },
        }


class ModelPlannerTests(unittest.TestCase):
    def test_planner_brief_is_bounded_and_keeps_stack_guidance(self):
        state = planner_state(LargeEngine())
        encoded = json.dumps(state, default=str)
        self.assertLessEqual(len(encoded), 32_000)
        self.assertIn("react", state["technologies"])
        self.assertTrue(any("source maps" in item for item in state["technology_guidance"]))
        self.assertTrue(state["services"])
        self.assertTrue(state["research_questions"] or state["hypotheses"])

    def test_valid_json_proposals_are_typed(self):
        client = FakeClient('[{"role":"xss-reviewer","skill":"client-side-security","goal":{"url":"https://example.com/search?q=test","parameter":"q"},"priority":8}]')
        proposals = ModelPlanner(client).propose(FakeEngine())
        self.assertEqual(proposals[0]["role"], "xss-reviewer")
        self.assertEqual(proposals[0]["goal"]["parameter"], "q")
        self.assertEqual(proposals[0]["priority"], 8)

    def test_code_fence_and_empty_plan(self):
        client = FakeClient('```json\n[]\n```')
        self.assertEqual(ModelPlanner(client).propose(FakeEngine()), [])

    def test_invalid_output_fails_closed(self):
        with self.assertRaises(ValueError):
            ModelPlanner(FakeClient("not-json")).propose(FakeEngine())
        with self.assertRaises(ValueError):
            ModelPlanner(FakeClient('[{"role":"xss-reviewer","goal":"not-an-object"}]')).propose(FakeEngine())


if __name__ == "__main__":
    unittest.main()
