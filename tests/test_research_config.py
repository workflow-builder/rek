import json
import os
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "notebook"))
from research_config import load_settings, save_settings

class ConfigTests(unittest.TestCase):
    def test_no_keys_or_embedded_credentials_in_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"settings.json"
            path.write_text(json.dumps({"model":"example","api_key":"fictional-old-key"}),encoding="utf-8")
            self.assertEqual(load_settings(path),{"model":"example"})
            save_settings(path,{"model":"example","api_key":"fictional-key","remote_url":"https://user:dummy@invalid.example"})
            self.assertEqual(json.loads(path.read_text()),{"model":"example"})
            if os.name=="posix":
                self.assertEqual(path.stat().st_mode & 0o777,0o600)

    def test_symlink_is_rejected(self):
        if os.name!="posix":
            self.skipTest("symlink setup not portable")
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"target.json"
            target.write_text("{}")
            settings=Path(tmp)/"settings.json"
            settings.symlink_to(target)
            self.assertEqual(load_settings(settings),{})
            with self.assertRaises(ValueError):
                save_settings(settings,{"model":"example"})
            self.assertEqual(target.read_text(),"{}")

if __name__=="__main__":
    unittest.main()
