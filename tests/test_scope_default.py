"""Regression tests for deny-by-default authorization (synthetic names, no networking)."""
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scanners"))
from rek_scope import ScopeManager

class ScopeDefaultTests(unittest.TestCase):
    def test_missing_scope_denied(self):
        self.assertFalse(ScopeManager(silent=True).is_in_scope("demo.invalid"))

    def test_exclusion_only_denied(self):
        scope = ScopeManager(silent=True)
        scope.add_scope("excluded.invalid", in_scope=False)
        self.assertFalse(scope.is_in_scope("demo.invalid"))

    def test_explicit_scope_and_exclusions(self):
        scope = ScopeManager(silent=True)
        scope.add_scope("demo.invalid")
        self.assertTrue(scope.is_in_scope("demo.invalid"))
        self.assertFalse(scope.is_in_scope("other.invalid"))
        scope.add_scope("demo.invalid", in_scope=False)
        self.assertFalse(scope.is_in_scope("demo.invalid"))

    def test_scoped_url_ignores_port_and_path(self):
        scope = ScopeManager(silent=True)
        scope.add_scope("https://demo.invalid:8443/start")
        self.assertTrue(scope.is_in_scope("demo.invalid"))
        self.assertTrue(scope.is_in_scope("https://demo.invalid:9443/other"))
        self.assertFalse(scope.is_in_scope("other.invalid"))

    def test_ipv6_exact_and_cidr(self):
        scope = ScopeManager(silent=True)
        scope.add_scope("::1")
        scope.add_scope("2001:db8::/32")
        self.assertTrue(scope.is_in_scope("::1"))
        self.assertTrue(scope.is_in_scope("[::1]:8080"))
        self.assertTrue(scope.is_in_scope("2001:db8::1"))
        self.assertFalse(scope.is_in_scope("2001:db9::1"))

if __name__ == "__main__":
    unittest.main()
