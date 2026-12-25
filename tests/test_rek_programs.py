import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rek_agent.programs import (
    EngagementProfile, ExecutionProfile, IdentityContext, ProfileError, RatePolicy,
)


class ProfileTests(unittest.TestCase):
    def test_target_defaults_and_scope(self):
        exact = EngagementProfile.for_target("example.com")
        self.assertTrue(exact.scope_gate().enforcing)
        self.assertEqual(exact.scope_gate().check_targets(["other.example.com"]), ["other.example.com"])
        wildcard = EngagementProfile.for_target("*.example.com")
        self.assertEqual(wildcard.scope_gate().check_targets(["api.example.com"]), [])
        cidr = EngagementProfile("192.0.2.1", in_scope=["192.0.2.0/24"])
        self.assertEqual(cidr.in_scope, ["192.0.2.0/24"])
        self.assertEqual(cidr.scope_gate().check_targets(["192.0.2.99"]), [])

    def test_roundtrip_has_no_secret_values_and_env_resolution(self):
        identity = IdentityContext(
            "user-a", role="reader", tenant="acme", headers_env="REK_TEST_HEADERS",
            cookies_env="REK_TEST_COOKIES", storage_state_env="REK_TEST_STATE",
        )
        profile = EngagementProfile(
            "example.com", ["*.example.com"], ["admin.example.com"],
            execution=ExecutionProfile.AUTHENTICATED, identities=[identity],
            request_headers_env="REK_TEST_DEFAULT_HEADERS",
        )
        with patch.dict(os.environ, {
            "REK_TEST_HEADERS": '{"X-User-Id":"1","Authorization":"Bearer synthetic"}',
            "REK_TEST_COOKIES": '{"session":"synthetic"}',
            "REK_TEST_STATE": '{"cookies":[],"origins":[]}',
            "REK_TEST_DEFAULT_HEADERS": '{"X-Bug-Bounty":"synthetic-research"}',
        }):
            self.assertEqual(profile.identity("user-a").headers()["Authorization"], "Bearer synthetic")
            self.assertEqual(profile.request_headers()["X-Bug-Bounty"], "synthetic-research")
            self.assertEqual(profile.identity("user-a").cookies()["session"], "synthetic")
            self.assertEqual(profile.identity("user-a").storage_state()["cookies"], [])
        text = json.dumps(profile.to_dict())
        self.assertNotIn("Bearer synthetic", text)
        self.assertNotIn('{"session"', text)
        self.assertNotIn("synthetic-research", text)
        self.assertIn("REK_TEST_HEADERS", text)
        restored = EngagementProfile.from_dict(profile.to_dict())
        self.assertEqual(restored.request_headers_env, "REK_TEST_DEFAULT_HEADERS")
        self.assertEqual(restored.identities[0].role, "reader")
        self.assertEqual(restored.execution, ExecutionProfile.AUTHENTICATED)

    def test_execution_modes_are_capability_profiles(self):
        comprehensive = EngagementProfile.for_target("example.com", ExecutionProfile.COMPREHENSIVE)
        self.assertTrue(comprehensive.allows_shell)
        self.assertTrue(comprehensive.allows_browser)
        self.assertTrue(comprehensive.allows_active)
        passive = EngagementProfile.for_target("example.com", ExecutionProfile.PASSIVE)
        self.assertFalse(passive.allows_active)
        self.assertFalse(passive.allows_shell)
        with self.assertRaises(ProfileError):
            EngagementProfile("example.com", ["example.com"], execution=ExecutionProfile.AUTHENTICATED)

    def test_hackerone_document_import_and_policy_diff(self):
        document = {
            "handle": "synthetic-program",
            "targets": {
                "in_scope": [
                    {"asset_identifier": "*.example.com", "eligible_for_submission": True},
                    {"asset_identifier": "skip.example.com", "eligible_for_submission": False},
                ],
                "out_of_scope": [{"asset_identifier": "admin.example.com"}],
            },
        }
        profile = EngagementProfile.from_program_document(document, "hackerone")
        self.assertEqual(profile.in_scope, ["*.example.com"])
        self.assertEqual(profile.out_of_scope, ["admin.example.com"])
        newer = EngagementProfile.from_dict({
            **profile.to_dict(), "in_scope": ["*.example.com", "api.example.com"],
            "version": 2,
        })
        diff = profile.diff(newer)
        self.assertEqual(diff["in_scope_added"], ["api.example.com"])
        self.assertFalse(diff["execution_changed"])

    def test_bugcrowd_flat_scope_and_method_policy(self):
        document = {
            "name": "synthetic-program",
            "scope": [
                {"target": "example.com", "in_scope": True},
                {"target": "other.example.com", "in_scope": False},
            ],
        }
        profile = EngagementProfile.from_program_document(document, "bugcrowd")
        self.assertEqual(profile.in_scope, ["example.com"])
        self.assertEqual(profile.out_of_scope, ["other.example.com"])
        profile.prohibited_methods.add("DELETE")
        self.assertFalse(profile.allows_method("DELETE"))
        self.assertTrue(profile.allows_method("POST"))

    def test_private_save_and_invalid_inputs(self):
        profile = EngagementProfile.for_target("example.com")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "program.json"
            profile.save(output)
            self.assertEqual(oct(os.stat(output).st_mode & 0o777), "0o600")
            with self.assertRaises(FileExistsError):
                profile.save(output)
            restored = EngagementProfile.from_file(output)
            self.assertEqual(restored.target, "example.com")
            invalid = Path(directory) / "invalid.json"
            invalid.write_text("{}")
            with self.assertRaises(ProfileError):
                EngagementProfile.from_file(invalid)


if __name__ == "__main__":
    unittest.main()
