"""Offline tests for the resource graph summary."""
import tempfile
import unittest
from pathlib import Path

from rek_agent import web
from rek_agent.engine import ResearchEngine
from rek_agent.graph import KnowledgeGraph
from rek_agent.programs import EngagementProfile
from rek_agent.resource_graph import build, host_of


class ResourceGraphTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.graph = KnowledgeGraph(Path(directory.name) / "graph.db")
        self.addCleanup(self.graph.close)
        self.orders = self.graph.add_asset("endpoint", "https://a.example.com/orders/1?sort=asc")
        self.graph.add_asset("endpoint", "https://a.example.com/orders/2?sort=desc")
        self.graph.add_asset("endpoint", "https://b.example.com/login")
        self.graph.add_asset("endpoint", "https://b.example.com/login?next=rek-baseline")
        self.graph.add_task("t1", "run", "surface-mapper", "map", '{"url":"https://a.example.com"}', asset_id=self.orders)
        self.graph.update_task("t1", "completed")
        self.graph.add_task("t2", "run", "xss-reviewer", "xss", '{"url":"https://b.example.com/login"}')
        self.graph.add_hypothesis(
            "Map ownership for https://a.example.com/orders/1", asset_id=self.orders,
            rationale="Derived from observed authorization-boundary route semantics; not a vulnerability claim.",
        )

    def nodes(self, **options):
        return {node["key"]: node for node in build(self.graph, **options)["nodes"]}

    def test_routes_are_deduplicated_and_payload_urls_are_excluded(self):
        nodes = self.nodes()
        self.assertEqual((nodes["routes"]["total"], nodes["routes"]["done"]), (2, 1))
        self.assertEqual(nodes["untested"]["total"], 1)
        self.assertEqual([item["text"] for item in nodes["parameters"]["items"]], ["sort"])

    def test_waiting_work_is_planned_until_the_run_ends(self):
        nodes = self.nodes()
        self.assertEqual(nodes["task:xss-reviewer"]["links"], {"b.example.com": 1})
        self.assertEqual(nodes["question:authorization-boundary"]["total"], 1)
        ended = self.nodes(ended=True)
        self.assertFalse([node for node in ended.values() if node["group"] == "planned"])
        self.assertEqual((ended["unfinished"]["total"], ended["unanswered"]["total"]), (1, 1))

    def test_host_filter_narrows_counts_but_keeps_links(self):
        routes = self.nodes(host="b.example.com")["routes"]
        self.assertEqual((routes["total"], routes["done"]), (1, 0))
        self.assertEqual(set(routes["links"]), {"a.example.com", "b.example.com"})

    def test_only_the_requested_node_lists_every_item(self):
        for number in range(80):
            self.graph.add_asset("endpoint", f"https://c.example.com/page-{number}")
        first, full = self.nodes(), self.nodes(full="routes")
        self.assertEqual((len(first["routes"]["items"]), first["routes"]["more"]), (60, True))
        self.assertEqual((len(full["routes"]["items"]), full["routes"]["more"]), (82, False))
        self.assertTrue(full["untested"]["more"])

    def test_host_parsing(self):
        self.assertEqual(host_of("https://A.example.com:8443/x"), "a.example.com")
        self.assertEqual(host_of("example.com"), "example.com")
        self.assertEqual(host_of("http://[bad"), "")


class ResourceEndpointTests(unittest.TestCase):
    def setUp(self):
        defaults, runs = dict(web._DEFAULTS), dict(web.RUNS)
        self.addCleanup(lambda: (web._DEFAULTS.clear(), web._DEFAULTS.update(defaults), web.RUNS.clear(), web.RUNS.update(runs)))
        web._DEFAULTS.update(token="test-token-with-at-least-32-characters")
        self.headers = {"X-REK-Token": web._DEFAULTS["token"], "Host": "127.0.0.1:5050"}
        self.client = web.app.test_client()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = ResearchEngine.create(EngagementProfile.for_target("example.com"), directory.name)
        self.addCleanup(self.engine.close)
        self.engine._new_run()
        self.run_id = self.engine.run_id
        web.RUNS[self.run_id] = web.Run(self.run_id, "example.com", str(self.engine.graph.path), engine=self.engine, done=True)

    def test_resources_require_the_token_and_a_known_run(self):
        path = f"/api/agent/{self.run_id}/resources"
        self.assertEqual(self.client.get(path, headers={"Host": "127.0.0.1"}).status_code, 403)
        self.assertEqual(self.client.get(path, headers=self.headers).status_code, 200)
        self.assertEqual(self.client.get("/api/agent/none/resources", headers=self.headers).status_code, 404)

    def test_queued_work_in_a_restored_run_is_still_planned(self):
        self.engine._queue_intent("surface-mapper", "attack-surface-mapping", {"url": "https://example.com"})
        data = self.client.get(f"/api/agent/{self.run_id}/resources", headers=self.headers).get_json()
        self.assertFalse(data["ended"])
        self.assertIn("task:surface-mapper", [node["key"] for node in data["nodes"]])

    def test_goals_can_be_cleared_but_not_omitted(self):
        from unittest.mock import patch

        path = f"/api/agent/{self.run_id}/goals"
        notes = self.engine.profile.notes
        with patch.object(web, "_start_run_thread", return_value=True):
            self.assertEqual(self.client.post(path, json={"goals": "First\nSecond"}, headers=self.headers).status_code, 200)
            self.assertEqual(self.client.post(path, json={}, headers=self.headers).status_code, 400)
            self.assertEqual(self.engine.profile.source["operator_goals"], "First\nSecond")
            self.assertEqual(self.client.post(path, json={"goals": ""}, headers=self.headers).status_code, 200)
        self.assertEqual((self.engine.profile.notes, self.engine.profile.source["operator_goals"]), (notes, ""))


if __name__ == "__main__":
    unittest.main()
