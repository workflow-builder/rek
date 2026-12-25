import io
import json
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "notebook"))
from research_workspace import Workspace
from research_review import review_workspace, parse_model_reply, editorial_review

def envelope(flags):
    return json.dumps({"response":json.dumps({"flags":flags})}).encode()

class FakeLocal:
    def __init__(self, flags):
        self.flags = flags
        self.request = None
    def open(self, req, timeout):
        self.request = req
        return io.BytesIO(envelope(self.flags))

class ReviewTests(unittest.TestCase):
    def test_fixed_output_rejects_model_instructions(self):
        self.assertEqual(parse_model_reply(envelope(["limitations"]))["flags"], ["limitations"])
        for flags in (["run command"], ["none","clarity"], "clarity", [5]):
            with self.assertRaises(ValueError):
                parse_model_reply(envelope(flags))

    def test_model_only_receives_explicit_summary_and_loopback(self):
        fake = FakeLocal(["clarity"])
        with self.assertRaises(ValueError):
            editorial_review("Fictional note", "local-model", opener=fake)
        self.assertIsNone(fake.request)
        result = editorial_review("Fictional note api_key: dummy", "local-model", confirmed=True, opener=fake)
        self.assertEqual(result["flags"], ["clarity"])
        self.assertEqual(fake.request.full_url, "http://127.0.0.1:11434/api/generate")
        self.assertNotIn(b"dummy", fake.request.data)

    def test_quality_flags_review_status_and_duplicates(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sample = root/"sample.txt"
            sample.write_text("Fictional note", encoding="utf-8")
            with Workspace.create(root/"review", "Fictional review", "Fiction only") as w:
                ref = w.import_file(sample, confirmed_sanitized=True)
                a = w.add_finding("Duplicate",ref,1,1,"Documented fact","Illustration","Clarify documentation")
                b = w.add_finding("duplicate",ref,1,1,"Documented fact","Illustration","Clarify documentation")
                w.review(a,confirmed=True)
                report = review_workspace(w)
                self.assertEqual(report["count"],2)
                self.assertTrue(all(any("Repeated" in f for f in r["quality_flags"]) for r in report["items"]))
                self.assertIn("Human review outstanding", next(r for r in report["items"] if r["id"]==b)["quality_flags"])
                w.db.execute("UPDATE evidence SET body='changed' WHERE id=?", (ref,))
                self.assertTrue(any("fingerprint mismatch" in f for f in review_workspace(w)["items"][0]["quality_flags"]))

if __name__ == "__main__":
    unittest.main()
