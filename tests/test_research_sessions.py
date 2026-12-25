import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "notebook"))
import research_sessions as monitor
from research_workspace import Workspace


class SessionMapTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.notebooks = [self.root / "one", self.root / "two"]
        self.sample = self.root / "private-label.md"
        self.sample.write_text("Sample material\n", encoding="utf-8")
        for directory in self.notebooks:
            with Workspace.create(directory, directory.name, "Private approval") as w:
                eid = w.import_file(self.sample, confirmed_sanitized=True)
                w.add_finding("Private note", eid, 1, 1, "Local only", "Incomplete", "Edit copy")

    def test_shared_files_and_minimal_export(self):
        data = monitor.snapshot(self.notebooks)
        a, b = data["sessions"]
        self.assertEqual(a["files"], [[1, "md", 1, 0]])
        self.assertEqual(a["files"], b["files"])
        self.assertEqual(a["events"][0][1:], ["draft", 1])
        with Workspace(self.notebooks[0]) as w:
            raw = json.dumps(data)
            for private in ("Sample material", "private-label", "Private note", "Local only",
                            "Private approval", str(self.root), w.list_evidence()[0]["digest"]):
                self.assertNotIn(private, raw)
            self.assertEqual(len(w.audit_history()), 3)
            w.review(w.list_findings()[0]["id"], confirmed=True)
        a, b = monitor.snapshot(self.notebooks)["sessions"]
        self.assertEqual(a["files"][0][3], 1)
        self.assertEqual(b["files"][0][3], 0)
        self.assertEqual(a["events"][0][1:], ["review", 1])

    def test_empty_notebook_with_unusual_name_and_standalone_map(self):
        empty = self.root / "empty"
        with Workspace.create(empty, "Notes </script> & diagrams", "Sample"):
            pass
        output = self.root / "session-map.html"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(monitor.main([str(empty), "--output", str(output)]), 0)
        source = output.read_text(encoding="utf-8")
        self.assertIn('id="session-data"', source)
        self.assertIn(r"Notes \u003c/script>", source)
        self.assertNotIn('<script src=', source)
        self.assertNotIn('href="monitor.css"', source)
        self.assertIn('"files":[]', source)

    def test_new_import_does_not_renumber_other_sessions_in_a_feed(self):
        aliases = {}
        with Workspace(self.notebooks[1]) as w:
            self.sample.write_text("Another file", encoding="utf-8")
            w.import_file(self.sample, confirmed_sanitized=True)
        before = monitor.snapshot(self.notebooks, aliases=aliases)
        with Workspace(self.notebooks[0]) as w:
            self.sample.write_text("A later file", encoding="utf-8")
            w.import_file(self.sample, confirmed_sanitized=True)
        after = monitor.snapshot(self.notebooks, aliases=aliases)
        self.assertEqual(before["sessions"][1], after["sessions"][1])
        self.assertNotEqual(after["sessions"][0]["files"][1][0], after["sessions"][1]["files"][1][0])

    def test_input_boundaries(self):
        for inputs in ([], [self.root], [self.notebooks[0]] * 2, self.notebooks * 13):
            with self.assertRaises((OSError, ValueError)):
                monitor.snapshot(inputs)
        if os.name == "posix":
            link = self.root / "link"
            link.symlink_to(self.notebooks[1])
            with self.assertRaises(ValueError):
                monitor.snapshot([link])
            self.notebooks[0].chmod(0o755)
            with self.assertRaises(ValueError):
                monitor.snapshot(self.notebooks)

    def test_explicit_output_and_private_permissions(self):
        path = self.root / "sessions.json"
        data = monitor.snapshot(self.notebooks)
        monitor.save(path, data)
        if os.name == "posix":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(path.read_bytes()), data)
        with self.assertRaises(FileExistsError):
            monitor.save(path, data)
        with self.assertRaises(ValueError):
            monitor.save(self.sample, data)

    def test_watch_picks_up_new_events(self):
        out = self.root / "sessions.json"
        calls = []
        def update(_):
            if calls:
                raise KeyboardInterrupt
            calls.append(True)
            with Workspace(self.notebooks[0]) as ws:
                ws.review(ws.list_findings()[0]["id"], confirmed=True)
        with patch.object(monitor.time, "sleep", side_effect=update), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(monitor.main([str(self.notebooks[0]), "--output", str(out), "--watch", "2"]), 0)
        self.assertEqual(json.loads(out.read_bytes())["sessions"][0]["files"][0][3], 1)


if __name__ == "__main__":
    unittest.main()
