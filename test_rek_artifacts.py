"""Evidence and replay integration tests using a synthetic loopback HTTP server."""
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock

from rek_agent.artifacts import ArtifactError, ArtifactStore, EvidenceRecorder
from rek_agent.graph import KnowledgeGraph
from rek_agent.http_client import HttpRequest, ResearchHttpClient
from rek_agent.safety import ScopeGate, ScopeViolation


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/start":
            self._send(302, b"redirect", {"Location": "/final?x=1"})
        elif self.path == "/outside":
            self._send(302, b"outside", {"Location": "https://outside.invalid/"})
        elif self.path.startswith("/final"):
            self._send(200, b"synthetic-full-body", {"X-Test": "full-evidence"})
        elif self.path == "/large":
            self._send(200, b"x" * 100)
        elif self.path == "/headers":
            self._send(200, self.headers.get("X-Bug-Bounty", "").encode())
        else:
            self._send(404, b"not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self._send(201, b"created", {"X-Test": "post"})

    def log_message(self, *args):
        pass


class ArtifactStoreTests(unittest.TestCase):
    def test_encrypted_roundtrip_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            store = ArtifactStore(directory)
            record = store.put("synthetic-secret", "test-artifact")
            self.assertNotIn(b"synthetic-secret", record.path.read_bytes())
            self.assertEqual(store.get_text(record.id), "synthetic-secret")
            raw = bytearray(record.path.read_bytes())
            raw[-1] ^= 1
            record.path.write_bytes(raw)
            with self.assertRaises(ArtifactError):
                store.get(record.id)
            self.assertEqual(oct(os.stat(store.key_path).st_mode & 0o777), "0o600")


class HttpEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.graph = KnowledgeGraph(Path(self.tmp.name) / "evidence.db")
        self.addCleanup(self.graph.close)
        self.scope = ScopeGate.from_entries(["127.0.0.1"])
        self.client = ResearchHttpClient(
            self.graph, self.scope, ArtifactStore(Path(self.tmp.name) / "artifacts"),
            governor=Mock(),
        )

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_redirect_capture_full_response_and_exact_replay(self):
        response = self.client.request(HttpRequest("GET", self.base + "/start", follow_redirects=True))
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b"synthetic-full-body")
        self.assertEqual(len(response.redirect_chain), 1)
        recorder = self.client.recorder
        self.assertEqual(recorder.response_body(response.evidence_id), b"synthetic-full-body")
        replayed = self.client.replay(response.evidence_id)
        self.assertEqual(replayed.status, 200)
        self.assertNotEqual(replayed.evidence_id, response.evidence_id)
        self.assertGreaterEqual(self.graph.summary()["exchanges"], 3)

    def test_credentials_are_redacted_in_index_but_encrypted_for_replay(self):
        response = self.client.request(HttpRequest(
            "POST", self.base + "/echo", headers={"Authorization": "Bearer synthetic-secret"},
            body=b'{"synthetic":true}',
        ), agent_id="agent-test", task_id="task-test")
        self.assertEqual(response.status, 201)
        exchange = self.graph.get_exchange(response.evidence_id)
        self.assertEqual(exchange["request"]["headers"]["Authorization"], "<redacted>")
        self.assertEqual(exchange["agent_id"], "agent-test")
        replay = self.client.recorder.replay_request(response.evidence_id)
        self.assertEqual(replay["headers"]["Authorization"], "Bearer synthetic-secret")
        self.assertEqual(replay["body"], b'{"synthetic":true}')
        for path in (Path(self.tmp.name) / "artifacts" / "objects").rglob("*.rek"):
            self.assertNotIn(b"synthetic-secret", path.read_bytes())

    def test_default_headers_are_sent_and_available_for_replay(self):
        client = ResearchHttpClient(
            self.graph, self.scope, ArtifactStore(Path(self.tmp.name) / "artifacts-default-headers"),
            governor=Mock(), default_headers={"X-Bug-Bounty": "REK"},
        )
        response = client.request(HttpRequest("GET", self.base + "/headers"))
        self.assertEqual(response.body, b"REK")
        replay = client.recorder.replay_request(response.evidence_id)
        self.assertEqual(replay["headers"]["X-Bug-Bounty"], "REK")

    def test_out_of_scope_redirect_is_not_followed(self):
        with self.assertRaises(ScopeViolation):
            self.client.request(HttpRequest("GET", self.base + "/outside", follow_redirects=True))
        self.assertEqual(self.graph.summary()["exchanges"], 1)

    def test_truncation_is_explicit_in_evidence(self):
        response = self.client.request(HttpRequest("GET", self.base + "/large", max_body=10))
        self.assertTrue(response.truncated)
        self.assertEqual(response.body, b"x" * 10)
        self.assertEqual(self.client.recorder.response_body(response.evidence_id), b"x" * 10)


if __name__ == "__main__":
    unittest.main()
