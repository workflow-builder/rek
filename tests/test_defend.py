import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "review"))
import rek_advisories as publisher
import rek_defend as agent

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "review" / "example-checks.json"
ID = "GHSA-abcd-1234-efgh"  # Fictional identifier from the API documentation.
LINK = {"id": ID, "ecosystem": "npm", "package": "sample"}
RECORD = {
    "ghsa_id": ID, "updated_at": "2025-10-01T00:00:00Z", "type": "reviewed",
    "withdrawn_at": None, "severity": "moderate",
    "vulnerabilities": [{"package": {"name": "sample", "ecosystem": "npm"},
                         "first_patched_version": "1.2.3"}],
}


def find(report, key):
    return next(i for i in report["items"] if i["id"] == key)


class Defense(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "defense.sqlite3"
        self.conn = agent.open_store(self.db)
        self.addCleanup(self.conn.close)

    def save(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return str(path)

    def step(self, *args):
        parsed = agent.parser().parse_args([str(a) for a in args])
        return agent.process(self.conn, parsed)[0]

    def test_cli_before_optional_dependencies_and_gate(self):
        command = [sys.executable, "-S", str(ROOT / "rek.py"), "defend"]
        first = subprocess.run(command + ["--demo", "--db", str(self.db), "--json", "--gate"],
                               text=True, capture_output=True)
        self.assertEqual(first.returncode, 2, first.stderr)
        self.assertEqual(json.loads(first.stdout)["next"], "ATL-248")
        history = subprocess.check_output(command + ["--history", "--db", str(self.db), "--json"])
        self.assertEqual(json.loads(history)[0]["version"], 1)

    def test_owner_approval_and_advisory_hold_are_separate(self):
        initial = agent.evaluate(None, demo=True)["workspace"]
        initial["issues"] = [i for i in initial["issues"] if i["id"] == "ATL-224"]
        initial["events"] = [e for e in initial["events"] if e["issue"] == "ATL-224"]
        export = self.root / "out.json"
        context = {"impact": {}, "advisories": {"ATL-224": LINK}}
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cmd = ["--db", str(self.db), "--gate"]
            self.assertEqual(agent.main(cmd + ["--workspace", self.save("one", initial)]), 0)
            self.assertEqual(agent.main(cmd + ["--context", self.save("ctx", context)]), 2)
            self.assertEqual(find(self.step(), "ATL-224")["action"], "review_advisory")
            self.assertEqual(agent.main(cmd + ["--advisories", self.save("record", [RECORD]),
                                             "--export", str(export)]), 0)
            self.assertEqual(json.loads(export.read_text(encoding="utf-8")), initial)
            self.assertEqual(agent.main(cmd + ["--export", str(export)]), 1)
            self.assertEqual(agent.main(cmd + ["--invalid"]), 1)

    def test_impact_priority_and_declared_severity(self):
        context = {"impact": {"Workers": "essential"}, "advisories": {}}
        report = self.step("--demo", "--context", self.save("context", context))
        self.assertEqual(report["next"], "ATL-246")
        reviewed = find(report, "ATL-248")
        self.assertEqual((reviewed["reported"], reviewed["severity"]), ("critical", "high"))
        self.assertTrue(reviewed["rationale"])
        self.assertIn("no maintainer assessment", find(report, "ATL-246")["flags"][0])

    def test_reopened_work_never_used_as_precedent_and_replay_is_idempotent(self):
        before = self.step("--demo")
        self.assertEqual(find(before, "ATL-248")["precedents"][0]["issue"], "ATL-224")
        report = self.step("--checks", SAMPLE)
        self.assertEqual(report["next"], "ATL-224")
        self.assertTrue(any(c["reopened"] and c["issue"] == "ATL-224" for c in report["changes"]))
        self.assertFalse(find(report, "ATL-248")["precedents"])
        again = self.step("--checks", SAMPLE)
        self.assertEqual(again["version"], 2)
        self.assertEqual(again["changes"], [])

    def test_invalid_batch_and_concurrent_writer_fail_atomically(self):
        self.step("--demo")
        before = agent.load(self.conn)
        invalid = json.loads(SAMPLE.read_text(encoding="utf-8"))
        invalid[-1]["revision"] = "stale"
        with self.assertRaisesRegex(ValueError, "current revision"):
            self.step("--checks", self.save("bad", invalid))
        self.assertEqual(before, agent.load(self.conn))
        self.step("--checks", SAMPLE)
        with self.assertRaisesRegex(ValueError, "another process"):
            agent.commit(self.conn, before[0], before[1], [])
        self.assertEqual(agent.load(self.conn)[0], 2)

    def test_feedback_and_workspace_memory(self):
        self.step("--demo", "--checks", SAMPLE)
        feedback = [{"type": "signoff", "issue": "ATL-248", "at": "2025-11-01T00:00:00Z",
                     "revision": "8f2c1a4", "actor": "Mira Chen", "note": "Reviewed batch."}]
        self.step("--feedback", self.save("feedback", feedback))
        self.assertEqual(find(self.step(), "ATL-248")["stage"], "closed")
        state = agent.load(self.conn)[1]
        state["workspace"]["events"].pop()
        with self.assertRaisesRegex(ValueError, "only append"):
            self.step("--workspace", self.save("old", state["workspace"]))

    def test_no_network_by_default_and_published_fix_provenance(self):
        context = {"impact": {}, "advisories": {"ATL-241": LINK}}
        with patch.object(publisher, "HTTPSConnection", side_effect=AssertionError):
            report = self.step("--demo", "--context", self.save("ctx", context))
            self.assertEqual(find(report, "ATL-241")["stage"], "hold")
            report = self.step("--advisories", self.save("feed", [RECORD]))
        item = find(report, "ATL-241")
        self.assertEqual(item["stage"], "patch")
        self.assertIn("1.2.3", item["remediation"][0])
        self.assertEqual(item["advisory"]["source"], "local file")
        self.assertIn("publisher ratings differ", item["flags"][-1])
        self.assertEqual(find(self.step(), "ATL-241")["advisory"], item["advisory"])

    def test_ambiguous_or_withdrawn_guidance_cannot_supply_a_fix(self):
        cases = [dict(withdrawn_at="2025-11-02T00:00:00Z"), dict(type="unreviewed"),
                 dict(vulnerabilities=[]), dict(vulnerabilities=RECORD["vulnerabilities"] + [
                     dict(RECORD["vulnerabilities"][0], first_patched_version="2.0.1")])]
        for variant in cases:
            cache = publisher.update_cache({}, {"X": LINK}, [{**RECORD, **variant}])
            result = publisher.guidance(LINK, cache)
            self.assertIn("hold", result)
            self.assertNotIn("first_patched", result)
        cache = publisher.update_cache({}, {"X": LINK}, [RECORD])
        with self.assertRaisesRegex(ValueError, "older"):
            publisher.update_cache(cache, {"X": LINK}, [dict(RECORD, updated_at="2020-01-01T00:00:00Z")])

    def test_refresh_is_deduplicated_bounded_and_concurrent(self):
        lock = Lock()
        calls = []
        active = peak = 0

        def lookup(key):
            nonlocal active, peak
            with lock:
                calls.append(key)
                active += 1
                peak = max(peak, active)
            time.sleep(0.03)
            with lock:
                active -= 1
            return publisher.normalize(dict(RECORD, ghsa_id=key), key)

        links = {str(i): dict(LINK, id=f"GHSA-abcd-{i:04d}-efgh") for i in range(8)}
        links["extra"] = links["2"]
        cache = publisher.update_cache({}, links, refresh=True, lookup=lookup)
        self.assertEqual(len(cache), 8)
        self.assertEqual(len(calls), 8)
        self.assertIn(peak, (2, 3, 4))
        self.assertTrue(all(r["source"] == "GitHub" for r in cache.values()))

    def test_advisory_is_bound_to_public_identifier(self):
        with patch.object(publisher, "HTTPSConnection") as connection:
            with self.assertRaises(ValueError):
                publisher.fetch("not-an-advisory")
            connection.assert_not_called()
            response = connection.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps(RECORD).encode()
            self.assertEqual(publisher.fetch(ID)["id"], ID)
            connection.assert_called_once_with("api.github.com", timeout=8)
            self.assertEqual(connection.return_value.request.call_args.args, ("GET", "/advisories/" + ID))
            response.status = 302
            with self.assertRaisesRegex(ValueError, "302"):
                publisher.fetch(ID)

    def test_watch_recovers_after_rejected_batch(self):
        self.step("--demo")
        packet = Path(self.save("batch", [{"invalid": True}]))
        waits = []

        def tick(_):
            if waits:
                raise KeyboardInterrupt
            waits.append(1)
            packet.write_bytes(SAMPLE.read_bytes())

        stderr = io.StringIO()
        with patch.object(agent.time, "sleep", side_effect=tick), contextlib.redirect_stderr(stderr), \
                contextlib.redirect_stdout(io.StringIO()):
            code = agent.main(["--watch", "1", "--db", str(self.db), "--checks", str(packet)])
        self.assertEqual(code, 130)
        self.assertIn("batch rejected", stderr.getvalue())
        self.assertEqual(self.step()["version"], 2)

    def test_advisory_refresh_failure_preserves_database(self):
        context = {"impact": {}, "advisories": {"ATL-241": LINK}}
        self.step("--demo", "--context", self.save("ctx", context))
        before = agent.load(self.conn)
        with patch.object(publisher, "HTTPSConnection", side_effect=OSError("offline")):
            with self.assertRaises(OSError):
                self.step("--checks", SAMPLE, "--refresh")
        self.assertEqual(agent.load(self.conn), before)


if __name__ == "__main__":
    unittest.main()
