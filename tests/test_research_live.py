import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "notebook"))
from research_live import LiveFeed, LiveMonitor
from research_presence import Window, clients, completed
from research_workspace import Workspace, main


class LiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "sessions"
        env = patch.dict(os.environ, {"REK_SESSION_HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        self.a, self.b = self.root / "private-folder", self.root / "second"
        for path in (self.a, self.b):
            with Workspace.create(path, "Same name", "Private authorization"):
                pass
        self.feed = LiveFeed()

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(list(map(str, args))), 0)

    def test_desktop_tasks_shared_files_privacy_and_switch(self):
        self.assertEqual(self.feed.read()["sessions"], [])
        sample = self.root / "private-label.md"
        sample.write_text("Hidden example", encoding="utf-8")
        with Workspace(self.a) as w, Workspace(self.b) as other:
            first = w.import_file(sample, confirmed_sanitized=True)
            second = other.import_file(sample, confirmed_sanitized=True)
            digest = w.evidence(first)["digest"]
            one, two = Window(), Window()
            one.show(self.a, "evidence", first)
            two.show(self.a, "draft", first)
            row, = self.feed.read()["sessions"]
            self.assertEqual(len(row["windows"]), 2)
            self.assertEqual({v["task"] for v in row["windows"]}, {"Viewing evidence", "Drafting note"})
            self.assertEqual(row["files"], [[1, "md", 0, 0]])
            two.show(self.b, "draft", second)
            before = self.feed.read()
            a, b = before["sessions"]
            self.assertNotEqual(a["id"], b["id"])
            self.assertEqual(a["windows"][0]["file"], b["windows"][0]["file"])
            self.assertEqual(len(a["windows"]), 1)
            one.pulse()
            self.assertEqual(self.feed.read()["revision"], before["revision"])
            note = w.add_finding("Secret title", first, 1, 1, "Private note", "Incomplete", "Edit")
            self.assertEqual(self.feed.read()["sessions"][0]["files"], [[1, "md", 1, 0]])
            w.review(note, confirmed=True)
            after = self.feed.read()
            self.assertEqual(after["sessions"][0]["files"], [[1, "md", 1, 1]])
            self.assertEqual(after["sessions"][0]["events"][0][1:], ["review", 1])
            for hidden in (first, second, note, digest, one.id, "Private authorization",
                           "private-folder", "private-label", "Hidden example", "Secret title", "Private note"):
                self.assertNotIn(hidden, json.dumps(after))
            one.close()
            self.assertEqual(self.feed.read()["sessions"], [b])
            two.close()
            self.assertEqual(self.feed.read()["sessions"], [])

    def test_cli_completion_not_a_running_window(self):
        at = 1800000000
        with patch("research_presence.time.time", return_value=at):
            self.cli("init", self.root / "new", "--name", "Example", "--authorization", "Private")
            self.cli("audit", self.root / "new")
            row, = self.feed.read()["sessions"]
            self.assertEqual(row["windows"], [])
            self.assertEqual(row["command"], {"task": "History viewed", "at": at})
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["show", str(self.a), "invalid"]), 2)
            self.assertEqual(len(clients()), 1)
        with patch("research_presence.time.time", return_value=at + 301):
            self.assertEqual(self.feed.read()["sessions"], [])

    def test_pulse_expiry_and_pinned_notebook(self):
        window = Window()
        feed = LiveFeed([self.b])
        with patch("research_presence.time.time", return_value=1000):
            window.show(self.a)
        with patch("research_presence.time.time", return_value=1010):
            window.pulse()
        with patch("research_presence.time.time", return_value=1018):
            self.assertEqual(len(feed.read()["sessions"]), 2)
        with patch("research_presence.time.time", return_value=1026):
            row, = feed.read()["sessions"]
            self.assertTrue(row["pinned"])
            self.assertEqual(row["windows"], [])
            self.assertEqual(clients(), [])

    def test_unavailable_notebook_does_not_hide_others(self):
        completed(self.a, "audit")
        completed(self.b, "audit")
        self.assertEqual(len(self.feed.read()["sessions"]), 2)
        self.a.rename(self.root / "gone")
        data = self.feed.read()
        self.assertEqual(len(data["sessions"]), 1)
        self.assertEqual(data["skipped"], 1)

    def test_local_registry_privacy_and_opt_out(self):
        self.cli("evidence", self.a)
        if os.name == "posix":
            self.assertEqual(self.home.stat().st_mode & 0o777, 0o700)
            self.assertEqual((self.home / "presence.sqlite").stat().st_mode & 0o777, 0o600)
            self.home.chmod(0o755)
            with self.assertRaises(ValueError):
                clients()
            self.home.chmod(0o700)
        with patch.dict(os.environ, {"REK_SESSION_HOME": "off"}):
            self.cli("audit", self.b)
            self.assertFalse(Window().show(self.b))
            with self.assertRaises(ValueError):
                LiveMonitor()
        self.assertEqual(len(clients()), 1)

    def test_loopback_map_and_conditional_updates(self):
        monitor = LiveMonitor()
        self.addCleanup(monitor.close)
        server = monitor.server
        self.assertEqual(server.server_address[0], "127.0.0.1")

        def request(path, headers=None, method="GET"):
            conn = http.client.HTTPConnection(*server.server_address, timeout=3)
            try:
                conn.request(method, path, headers=headers or {})
                reply = conn.getresponse()
                return reply.status, reply.headers, reply.read()
            finally:
                conn.close()

        prefix = server.prefix
        self.assertEqual(request("/state")[0], 404)
        self.assertEqual(request(prefix + "workspace.sqlite")[0], 404)
        self.assertEqual(request(prefix + "state", {"Host": "example.org"})[0], 404)
        self.assertEqual(request(prefix + "state", {"Origin": "https://example.org"})[0], 404)
        self.assertEqual(request(prefix + "state", method="POST")[0], 501)
        status, headers, body = request(prefix)
        self.assertEqual(status, 200)
        self.assertIn(b"data-live", body)
        self.assertIn(b"connect-src 'self'", body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIsNone(headers.get("Access-Control-Allow-Origin"))
        url = prefix + "state"
        state = json.loads(request(url)[2])
        self.assertEqual(state["sessions"], [])
        revision = {"X-REK-Revision": str(state["revision"])}
        self.assertEqual(request(url, revision)[0], 204)
        self.cli("audit", self.a)
        status, _, body = request(url, revision)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["sessions"][0]["command"]["task"], "History viewed")
        self.assertNotIn(b"private-folder", body)


if __name__ == "__main__":
    unittest.main()
