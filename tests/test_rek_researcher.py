"""Offline and local-lab tests for REK researcher modules and goal/launch lifecycle fixes."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from rek_agent import advisories, web
from rek_agent.engine import EngineConfig, ResearchEngine
from rek_agent.experiments import open_redirect
from rek_agent.programs import EngagementProfile, ExecutionProfile
from rek_agent.researcher import is_error_envelope, is_success_data
from rek_agent.validation import CandidateValidator


class _FakeResp:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}


class ComponentAndGuardTests(unittest.TestCase):
    def test_component_extraction_ignores_cache_busters(self):
        self.assertEqual(
            advisories.extract_components("https://cdn.test/jquery-2.2.4.min.js", ""),
            [("jquery", "2.2.4")],
        )
        self.assertEqual(
            advisories.extract_components("https://cdn.test/bootstrap.min.js?v=574", "/*! Bootstrap v5.3.8 */"),
            [("bootstrap", "5.3.8")],
        )
        # ?v=574 alone must not produce version 574.
        self.assertEqual(advisories.extract_components("https://cdn.test/bootstrap.min.js?v=574", ""), [])

    def test_loyalty_200_error_envelope_is_not_success(self):
        env = b'{"callDuration":"0","exception":{"exceptionCode":"106","exceptionMessage":"sourceID does not have required permissions"}}'
        self.assertTrue(is_error_envelope(env.decode()))
        self.assertFalse(is_success_data(_FakeResp(200, env, {"Content-Type": "application/json"})))

    def test_spa_shell_and_challenge_are_not_success(self):
        shell = b'<!doctype html><html><head><title>App</title></head><body><div id="root"></div></body></html>'
        self.assertFalse(is_success_data(_FakeResp(200, shell, {"Content-Type": "text/html"})))
        chl = b'<html><title>Just a moment...</title>/cdn-cgi/challenge-platform/h/g/orchestrate</html>' * 2
        self.assertFalse(is_success_data(_FakeResp(403, chl, {"Content-Type": "text/html"})))

    def test_real_json_is_success(self):
        body = b'{"items":[{"id":"cfg-1","name":"public configuration record"}]}'
        self.assertTrue(is_success_data(_FakeResp(200, body, {"Content-Type": "application/json"})))

    def test_reflected_xss_ignores_json_mime_canary(self):
        from rek_agent.experiments import ResponseSpec, reflected_xss

        canary = "rek<xssabc123>"
        baseline = ResponseSpec(200, {"Content-Type": "application/json"}, b'{"msg":"hi"}', 1)
        test = ResponseSpec(200, {"Content-Type": "application/json; charset=utf-8"}, ('{"msg":"' + canary + '"}').encode(), 2)
        result = reflected_xss(baseline, test, canary)
        self.assertEqual(result.verdict.value, "negative")

    def test_inner_redirect_candidate_vs_control(self):
        from rek_agent.experiments import ResponseSpec

        dest = "https://rek.invalid/"
        loc = "https://sso.example.test/gateway?returnUrl=" + dest
        cand = open_redirect(
            "https://app.example.test/login?ref=" + dest, dest,
            ResponseSpec(302, {"Location": loc}, b"", 1),
        )
        self.assertEqual(cand.verdict.value, "observation")
        self.assertEqual(cand.root_cause, "unvalidated-inner-redirect-target")
        ctrl = open_redirect(
            "https://app.example.test/login?ref=/home", dest,
            ResponseSpec(302, {"Location": "https://sso.example.test/gateway?returnUrl=/home"}, b"", 2),
        )
        self.assertNotEqual(ctrl.verdict.value, "candidate")


class _LabHandler(BaseHTTPRequestHandler):
    hits = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).hits.append((self.path, dict(self.headers)))
        path = self.path
        if path in ("/", "/index.html"):
            body = b'<!doctype html><html><head></head><body><div id="root"></div><script src="/static/main.123.js"></script></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/static/main.123.js":
            body = b'/*! jQuery v9.9.9 */\nconst baseURL="http://127.0.0.1:PORT";\nfetch("/api/config?mode=full");fetch("/api/config");\n'.replace(b"PORT", str(self.server.server_port).encode())
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        # Canonical protected endpoint demands bearer auth; path-normalized variant bypasses filter.
        if path in ("/api/config", "/api/config/"):
            body = b'{"errors":[{"code":"AUTH_MISSING_HEADER","description":"missing bearer"}]}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path in ("//api/config", "/./api/config") or path.startswith("/api/config;"):
            body = b'{"internalServiceName":"loyalty-orchestrator","environment":"staging","region":"us-east-1"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/login"):
            from urllib.parse import parse_qs, urlsplit
            q = parse_qs(urlsplit(path).query)
            ref = (q.get("next") or ["/home"])[0]
            loc = ref if ref.startswith("http") else "https://sso.lab.test/gateway?returnUrl=" + ref
            if ref == "/home":
                loc = "https://sso.lab.test/gateway?returnUrl=/home"
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.wfile.write(b"")
            return
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EngineLifecycleAndResearcherLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
        cls.port = cls.httpd.server_port
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _engine(self, tmp: str, max_intents: int = 12) -> ResearchEngine:
        profile = EngagementProfile(
            target=self.base, in_scope=["127.0.0.1"], execution=ExecutionProfile.COMPREHENSIVE,
        )
        engine = ResearchEngine.create(profile, tmp, EngineConfig(workers=1, max_intents=max_intents))
        engine._new_run()
        self.addCleanup(engine.close)
        return engine

    def test_recon_tasks_do_not_starve_research_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = self._engine(tmp, max_intents=12)
            for i in range(10):
                self.assertIsNotNone(engine._queue_intent("surface-mapper", "attack-surface-mapping", {"url": f"{self.base}/p{i}"}))
            # With old code the 12-intent cap was already consumed by surface mappers.
            first = engine._queue_intent("api-differential", "api-recon", {"url": self.base + "/api/config"})
            self.assertIsNotNone(first)
            goal_ids = engine.enqueue_operator_goals("Test auth bypass and open redirect on " + self.base)
            self.assertGreater(len(goal_ids), 0)

    def test_completed_operator_goals_do_not_starve_new_goals(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = self._engine(tmp, max_intents=12)
            # Simulate 40 historical completed operator tasks (past any old lifetime cap).
            for i in range(40):
                iid = engine._queue_intent("api-differential", "api-recon", {"url": f"{self.base}/api/config?n={i}", "operator": True}, priority=50)
                self.assertIsNotNone(iid)
                engine.queue.complete(iid, None) if False else None
                # Mark completed directly via queue internals-safe method using fake worker ownership not needed:
                engine.graph.update_task(iid, "completed")
                engine.queue.db.execute("UPDATE intents SET state='completed' WHERE id=?", (iid,))
            engine.queue.db.commit()
            # New operator goal must still be queued even though > max_intents historical operator tasks completed.
            new_id = engine._queue_intent("api-differential", "api-recon", {"url": f"{self.base}/api/config?fresh=1", "operator": True}, priority=50)
            self.assertIsNotNone(new_id)

    def test_api_differential_finds_normalization_bypass_and_validator_reproduces(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(advisories, "lookup_advisories", return_value=([], [])):
            engine = self._engine(tmp)
            # Seed JS extraction (records /api/config endpoint into graph).
            summary = engine.researcher.analyze_app if engine.researcher else None
            from rek_agent.researcher import ResearcherToolkit
            toolkit = ResearcherToolkit(engine.graph, engine.http, engine.methods)
            result = toolkit.analyze_app(self.base, "test-js", "t-js")
            self.assertGreaterEqual(result["endpoints_recorded"], 1)
            self.assertTrue(any(url.endswith("/api/config") for url in result["observed_get_endpoints"]))

            outcome = toolkit.api_differential(self.base + "/api/config", task_id="t-diff")
            self.assertEqual(outcome.assessment.verdict.value, "candidate")
            self.assertEqual(outcome.assessment.root_cause, "auth-filter-normalization-bypass")
            self.assertIsNotNone(outcome.finding_id)

            finding = engine.graph.get_finding(outcome.finding_id)
            validator = CandidateValidator(engine.http)
            vr = validator.validate(finding)
            self.assertEqual(vr.verdict, "reproduced", vr.rationale)

    def test_inner_redirect_chain_verification_rejects_fp_and_accepts_real(self):
        from urllib.parse import urlsplit

        holder = {}

        class DynHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                from urllib.parse import parse_qs
                sp = urlsplit(self.path)
                base = holder["base"]
                if sp.path == "/fp-start":
                    val = (parse_qs(sp.query).get("next") or ["/home"])[0]
                    self.send_response(302)
                    self.send_header("Location", f"{base}/fp-next?redirect={val}")
                    self.end_headers()
                elif sp.path == "/fp-next":
                    body = b"<html>login form, query ignored</html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif sp.path == "/real-start":
                    nxt = (parse_qs(sp.query).get("next") or ["/home"])[0]
                    loc = f"{base}/real-hop?dest={nxt}" if nxt.startswith("http") else f"{base}/home"
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.end_headers()
                elif sp.path == "/real-hop":
                    dest = (parse_qs(sp.query).get("dest") or ["/home"])[0]
                    self.send_response(302)
                    self.send_header("Location", dest)
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), DynHandler)
        holder["base"] = f"http://127.0.0.1:{httpd.server_port}"
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            base = holder["base"]
            profile = EngagementProfile(target=base, in_scope=["127.0.0.1"], execution=ExecutionProfile.COMPREHENSIVE)
            engine = ResearchEngine.create(profile, tmp, EngineConfig(workers=1))
            engine._new_run()
            self.addCleanup(engine.close)

            fp = engine.methods.open_redirect(base + "/fp-start", "next", destination="https://example.com/")
            self.assertEqual(fp.assessment.verdict.value, "negative")

            real = engine.methods.open_redirect(base + "/real-start", "next", destination="https://example.com/")
            self.assertEqual(real.assessment.verdict.value, "candidate")
            self.assertIsNotNone(real.finding_id)
            vr = CandidateValidator(engine.http).validate(engine.graph.get_finding(real.finding_id))
            self.assertEqual(vr.verdict, "reproduced", vr.rationale)

    def test_sourcemappingurl_different_filename_is_followed(self):
        class MapHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/":
                    body = b'<html><script src="/assets/application-abc123.js"></script></html>'
                    ct = "text/html"
                elif self.path == "/assets/application-abc123.js":
                    body = b'fetch("/crew-widgets/api/ping");\n//# sourceMappingURL=application.js.map\n'
                    ct = "application/javascript"
                elif self.path == "/assets/application.js.map":
                    body = json.dumps({"sources": ["src/widget.js"], "sourcesContent": ['fetch("/crew-widgets/api/from-map");']}).encode()
                    ct = "application/json"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), MapHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        with tempfile.TemporaryDirectory() as tmp:
            profile = EngagementProfile(target=base, in_scope=["127.0.0.1"], execution=ExecutionProfile.COMPREHENSIVE)
            engine = ResearchEngine.create(profile, tmp, EngineConfig(workers=1))
            self.addCleanup(engine.close)
            from rek_agent.researcher import ResearcherToolkit
            toolkit = ResearcherToolkit(engine.graph, engine.http, engine.methods)
            result = toolkit.analyze_app(base + "/")
            self.assertEqual(result["source_maps_analyzed"], 1)
            self.assertTrue(any("from-map" in u or "crew-widgets/api" in u for u in result["observed_get_endpoints"]))

    def test_run_completes_despite_individual_task_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = self._engine(tmp)
            engine._queue_intent("xss-reviewer", "client-side-security", {"url": "http://127.0.0.1:1/unreachable", "parameter": "q"})
            # Force failure with an intent whose URL is outside scope (raises ScopeViolation in method engine).
            engine._queue_intent("xss-reviewer", "client-side-security", {"url": "http://outside.invalid/search", "parameter": "q"})
            report = engine.run()
            self.assertEqual(report["stopped_reason"], "completed")
            self.assertEqual(engine.status, "completed")
            self.assertTrue(any(t["status"] == "failed" for t in report["tasks"]))

    def test_update_goals_executes_real_tasks_and_resumes_completed_run(self):
        defaults, runs = dict(web._DEFAULTS), dict(web.RUNS)
        self.addCleanup(lambda: (web._DEFAULTS.clear(), web._DEFAULTS.update(defaults), web.RUNS.clear(), web.RUNS.update(runs)))
        web._DEFAULTS.update(token="test-token-with-at-least-32-characters")
        headers = {"X-REK-Token": web._DEFAULTS["token"], "Host": "127.0.0.1:5050"}
        client = web.app.test_client()

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(advisories, "lookup_advisories", return_value=([], [])):
            engine = self._engine(tmp, max_intents=12)
            engine.queue.finish(engine.run_id, allow_task_failures=True)
            engine.status = "failed"  # simulate legacy failed status on loaded run
            run = web.Run(engine.run_id, self.base, str(engine.graph.path), engine=engine, done=True)
            web.RUNS[run.run_id] = run

            goal = f"Test open redirect and API auth bypass on {self.base}/login?next=/home"
            resp = client.post(f"/api/agent/{engine.run_id}/goals", json={"goals": goal}, headers=headers)
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertTrue(data["queued"] > 0)
            self.assertTrue(data["resumed"])
            self.assertTrue(run.thread and run.thread.is_alive() or run.done)
            run.thread.join(timeout=30)
            self.assertFalse(run.thread.is_alive(), "resumed goal run did not finish in time")
            self.assertEqual(run.error, "")
            self.assertEqual(engine.status, "completed")
            exchanges = engine.graph.list_exchanges(limit=200)
            self.assertGreater(len(exchanges), 0, "goal execution did not capture HTTP exchanges in graph.db")

    def test_submit_intents_rejects_out_of_scope_and_runs_in_scope(self):
        defaults, runs = dict(web._DEFAULTS), dict(web.RUNS)
        self.addCleanup(lambda: (web._DEFAULTS.clear(), web._DEFAULTS.update(defaults), web.RUNS.clear(), web.RUNS.update(runs)))
        web._DEFAULTS.update(token="test-token-with-at-least-32-characters")
        headers = {"X-REK-Token": web._DEFAULTS["token"], "Host": "127.0.0.1:5050"}
        client = web.app.test_client()

        with tempfile.TemporaryDirectory() as tmp:
            engine = self._engine(tmp)
            run = web.Run(engine.run_id, self.base, str(engine.graph.path), engine=engine, done=True)
            web.RUNS[run.run_id] = run
            resp = client.post(
                f"/api/agent/{engine.run_id}/intents",
                json={"proposals": [
                    {"role": "api-differential", "goal": {"url": "http://outside.invalid/api/config"}},
                    {"role": "unknown-role", "goal": {"url": self.base + "/api/config"}},
                ]},
                headers=headers,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["queued"], [])
            self.assertEqual(len(resp.get_json()["rejected"]), 2)
            self.assertFalse(any(i.role != "reporter" for i in engine.queue.list_intents(engine.run_id)))


if __name__ == "__main__":
    unittest.main()
