import unittest

from rek_agent.planning import ModelPlanner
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


class ModelPlannerTests(unittest.TestCase):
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
