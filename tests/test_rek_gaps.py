"""Offline tests for the ARTEX-gap modules: nuclei, OOB, offensive, knowledge, MCP."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import Mock

from werkzeug.serving import make_server

from labs.rek_lab import create_app
from rek_agent.artifacts import ArtifactStore
from rek_agent.graph import KnowledgeGraph
from rek_agent.http_client import ResearchHttpClient
from rek_agent.programs import IdentityContext
from rek_agent.safety import ScopeGate
from rek_agent.web_methods import WebMethodEngine
from rek_agent import nuclei_scan, offensive, knowledge_pack
from rek_agent.oob import OOBListener
from rek_agent.mcp_client import MCPManager, MCPServer

REPO = Path(__file__).resolve().parent.parent


class NucleiScanTests(unittest.TestCase):
    def test_scope_filter_keeps_only_allowed_hosts(self):
        scope = ScopeGate.from_entries(["example.com"])
        kept = nuclei_scan._scoped_targets(
            ["example.com", "evil.test", "https://example.com/a"], scope,
        )
        self.assertTrue(all("example.com" in u for u in kept))
        self.assertFalse(any("evil.test" in u for u in kept))

    def test_build_argv_is_fixed_and_bounded(self):
        argv = nuclei_scan.build_argv(
            "/bin/nuclei", ["https://example.com"], ["high", "bogus"], "cve;rm -rf", 9999, 999,
        )
        self.assertIn("-jsonl", argv)
        self.assertIn("-severity", argv)
        self.assertIn("high", argv[argv.index("-severity") + 1])
        self.assertNotIn("bogus", argv[argv.index("-severity") + 1])
        # tag sanitized: no spaces/semicolon survive
        tags = argv[argv.index("-tags") + 1]
        self.assertNotIn(" ", tags)
        self.assertEqual(argv[argv.index("-rate-limit") + 1], "200")  # clamped

    def test_missing_binary_is_reported_not_fatal(self):
        scope = ScopeGate.from_entries(["example.com"])
        orig = nuclei_scan.binary
        nuclei_scan.binary = lambda name="nuclei": None
        try:
            result = nuclei_scan.run_nuclei(["example.com"], scope)
        finally:
            nuclei_scan.binary = orig
        self.assertFalse(result["installed"])
        self.assertEqual(result["matches"], [])


class OOBListenerTests(unittest.TestCase):
    def test_callback_is_recorded_and_polled(self):
        listener = OOBListener()
        self.addCleanup(listener.stop)
        token = listener.register()
        self.assertEqual(listener.hits(token["token"]), [])
        with urllib.request.urlopen(token["url"] + "?x=1", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
        hits = listener.hits(token["token"])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["method"], "GET")
        self.assertIn("x=1", hits[0]["path"])

    def test_unknown_token_is_not_recorded(self):
        listener = OOBListener()
        self.addCleanup(listener.stop)
        listener.register()
        base = f"http://127.0.0.1:{listener.port}"
        try:
            urllib.request.urlopen(base + "/rekUNKNOWNtoken", timeout=5)
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 404)
        self.assertEqual(listener.hits("rekUNKNOWNtoken"), [])


class KnowledgePackTests(unittest.TestCase):
    def test_lookup_by_name_and_alias(self):
        self.assertEqual(knowledge_pack.lookup("idor")["matches"][0]["class"], "idor")
        self.assertEqual(knowledge_pack.lookup("bola")["matches"][0]["class"], "idor")

    def test_lookup_by_cwe(self):
        self.assertEqual(knowledge_pack.lookup("CWE-918")["matches"][0]["class"], "ssrf")

    def test_empty_query_is_safe(self):
        self.assertEqual(knowledge_pack.lookup("")["matches"], [])


class OffensiveTests(unittest.TestCase):
    def setUp(self):
        self.server = make_server("127.0.0.1", 0, create_app(), threaded=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.graph = KnowledgeGraph(Path(self.tmp.name) / "g.db")
        self.addCleanup(self.graph.close)
        self.http = ResearchHttpClient(
            self.graph, ScopeGate.from_entries(["127.0.0.1"]),
            ArtifactStore(Path(self.tmp.name) / "art"), governor=Mock(),
        )
        self.methods = WebMethodEngine(self.graph, self.http)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_race_probe_reports_structure(self):
        result = offensive.race_probe(self.http, self.base + "/", count=4)
        self.assertEqual(result["method"], "race-probe")
        self.assertEqual(result["requests"], 5)
        self.assertIn(result["verdict"], ("observation", "negative"))
        self.assertTrue(result["status_distribution"])

    def test_timing_probe_reports_medians(self):
        result = offensive.timing_probe(self.http, self.base + "/", self.base + "/", samples=2)
        self.assertEqual(result["method"], "timing-probe")
        self.assertIn("delta_ms", result)
        self.assertIsNotNone(result["baseline_evidence_id"])

    def test_auth_matrix_flags_cross_identity_read(self):
        owner = IdentityContext("owner", headers_env="REK_LAB_OWNER")
        other = IdentityContext("other", headers_env="REK_LAB_OTHER")
        os.environ["REK_LAB_OWNER"] = '{"X-User-Id":"2"}'
        os.environ["REK_LAB_OTHER"] = '{"X-User-Id":"1"}'
        self.addCleanup(lambda: os.environ.pop("REK_LAB_OWNER", None))
        self.addCleanup(lambda: os.environ.pop("REK_LAB_OTHER", None))
        matrix = offensive.AuthMatrix(self.methods, [owner, other])
        result = matrix.run([self.base + "/vuln/users/2"], ["bob@synthetic.rek"])
        self.assertEqual(result["candidate_cells"], 1)
        self.assertEqual(result["cells"][0]["verdict"], "candidate")

    def test_auth_matrix_requires_two_identities(self):
        matrix = offensive.AuthMatrix(self.methods, [IdentityContext("solo")])
        with self.assertRaises(ValueError):
            matrix.run([self.base + "/"])


# A tiny stdio MCP server used to exercise the client end to end, offline.
_FAKE_MCP_SERVER = r'''
import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fake","version":"1"}}})
    elif method == "notifications/initialized":
        pass
    elif method == "tools/list":
        send({"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"echo","description":"echo back"}]}})
    elif method == "tools/call":
        args = msg.get("params",{}).get("arguments",{})
        send({"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":json.dumps(args)}]}})
    else:
        send({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"no"}})
'''


class MCPClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server_py = Path(self.tmp.name) / "fake_server.py"
        self.server_py.write_text(_FAKE_MCP_SERVER, encoding="utf-8")

    def test_disabled_without_config(self):
        missing = Path(self.tmp.name) / "nope.json"
        manager = MCPManager.load(missing)
        self.assertFalse(manager.enabled)
        self.assertFalse(manager.status()["enabled"])

    def test_handshake_list_and_call(self):
        server = MCPServer("fake", [sys.executable, "-I", str(self.server_py)])
        self.addCleanup(server.stop)
        server.connect(timeout=15)
        self.assertTrue(server.connected)
        self.assertEqual(server.tools[0]["name"], "echo")
        result = server.call("echo", {"hello": "world"})
        text = result["content"][0]["text"]
        self.assertEqual(json.loads(text), {"hello": "world"})

    def test_manager_from_config(self):
        cfg = Path(self.tmp.name) / "mcp.json"
        cfg.write_text(json.dumps({
            "servers": {"fake": {"command": [sys.executable, "-I", str(self.server_py)]}}
        }), encoding="utf-8")
        manager = MCPManager.load(cfg)
        self.addCleanup(manager.stop)
        self.assertTrue(manager.enabled)
        tools = manager.list_tools()
        self.assertEqual(tools["fake"][0]["name"], "echo")
        out = manager.call("fake", "echo", {"a": 1})
        self.assertEqual(json.loads(out["content"][0]["text"]), {"a": 1})


class HelperScriptTests(unittest.TestCase):
    def test_homoglyph_generates_variants(self):
        script = REPO / "skills" / "homoglyph" / "scripts" / "homoglyph.py"
        out = subprocess.run(
            [sys.executable, "-I", str(script), "paypal", "--json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(out.returncode, 0)
        data = json.loads(out.stdout)
        self.assertGreater(data["count"], 0)
        self.assertNotIn("paypal", data["variants"])  # every variant differs

    def test_electron_fuses_decodes_sentinel(self):
        script = REPO / "skills" / "electron-fuses" / "scripts" / "electron_fuses.py"
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        blob = Path(tmp.name) / "fake.app"
        sentinel = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
        # schema version byte + RunAsNode enabled (0x31) + rest default (0x32)
        blob.write_bytes(b"\x00" * 64 + sentinel + b"\x01" + b"\x31" + b"\x32" * 7)
        out = subprocess.run(
            [sys.executable, "-I", str(script), str(blob), "--json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        report = json.loads(out.stdout)
        self.assertTrue(report["fuse_wire_found"])
        self.assertIn("RunAsNode", report["risky_fuses"])


if __name__ == "__main__":
    unittest.main()
