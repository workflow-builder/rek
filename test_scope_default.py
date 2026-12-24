"""Regression tests for deny-by-default authorization (synthetic names, no networking)."""
import unittest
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

if __name__ == "__main__":
    unittest.main()
