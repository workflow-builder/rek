"""Real browser integration against a synthetic loopback application."""
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from rek_agent.artifacts import ArtifactStore
from rek_agent.browser import BrowserError, BrowserSession
from rek_agent.graph import KnowledgeGraph
from rek_agent.safety import ScopeGate, ScopeViolation

CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


class BrowserHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b"<!doctype html><title>REK Synthetic</title><h1>Home</h1><a href='/next'>Next</a><script>document.body.dataset.ok='yes'</script>"
            status = 200
        elif self.path == "/next":
            body = b"<!doctype html><title>Next</title><p id='message'>Synthetic navigation</p>"
            status = 200
        else:
            body = b"not found"
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@unittest.skipUnless(CHROME.exists(), "local Chrome is required")
class BrowserIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), BrowserHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.graph = KnowledgeGraph(Path(self.tmp.name) / "browser.db")
        self.addCleanup(self.graph.close)
        self.store = ArtifactStore(Path(self.tmp.name) / "artifacts")
        self.session = BrowserSession(self.graph, ScopeGate.from_entries(["127.0.0.1"]), self.store)
        self.session.start()
        self.addCleanup(self.session.stop)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_real_navigation_actions_and_artifacts(self):
        result = self.session.execute({"action": "goto", "url": self.base + "/"})
        self.assertEqual(result["url"], self.base + "/")
        title = self.session.execute({"action": "evaluate", "script": "document.title"})
        self.assertIn("REK Synthetic", title["result"])
        self.session.execute({"action": "click", "selector": "a"})
        self.assertEqual(self.session.execute({"action": "url"})["url"], self.base + "/next")
        dom = self.session.execute({"action": "content"})
        self.assertIn("Synthetic navigation", self.store.get_text(dom["artifact_id"]))
        screenshot = self.session.execute({"action": "screenshot"})
        self.assertTrue(self.store.get(screenshot["artifact_id"]).startswith(b"\x89PNG"))
        cookies = self.session.execute({"action": "cookies"})
        self.assertEqual(self.store.get_text(cookies["artifact_id"]), "[]")
        self.assertGreater(self.graph.summary()["exchanges"], 0)
        with self.assertRaises(BrowserError):
            self.session.take_over()

    def test_navigation_outside_scope_is_rejected(self):
        with self.assertRaises(ScopeViolation):
            self.session.execute({"action": "goto", "url": "https://outside.invalid/"})


if __name__ == "__main__":
    unittest.main()
