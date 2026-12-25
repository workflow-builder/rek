import unittest

from rek_agent.experiments import (
    RequestSpec, ResponseSpec, Verdict, authorization_comparison, cors_cross_origin,
    error_based_sqli, open_redirect, reflected_xss, root_cause_fingerprint,
    security_controls, semantic_diff,
)


def response(status=200, body=b"", evidence=1, headers=None):
    return ResponseSpec(status, headers or {}, body, evidence)


class DiffAndFingerprintTests(unittest.TestCase):
    def test_request_normalization_and_root_cause(self):
        first = RequestSpec("GET", "https://example.com/users/123?a=1&b=2", {"Authorization": "secret", "X-Test": "yes"})
        second = RequestSpec("GET", "https://example.com/users/123?b=2&a=1", {"X-Test": "yes"})
        self.assertEqual(first.fingerprint(), second.fingerprint())
        self.assertEqual(first.fingerprint(False), second.fingerprint(False))
        different_value = RequestSpec("GET", "https://example.com/users/123?a=9&b=2", {"X-Test": "yes"})
        self.assertNotEqual(first.fingerprint(), different_value.fingerprint())
        self.assertEqual(first.fingerprint(False), different_value.fingerprint(False))
        other_context = RequestSpec("GET", "https://example.com/users/123?a=1&b=2", {"X-Test": "yes"}, context="other")
        self.assertNotEqual(first.fingerprint(), other_context.fingerprint())
        other = RequestSpec("GET", "https://example.com/users/999?a=9&b=8")
        self.assertEqual(
            root_cause_fingerprint("idor", first), root_cause_fingerprint("idor", other),
        )

    def test_semantic_diff_ignores_dynamic_values(self):
        baseline = response(body=b'{"id":"123e4567-e89b-12d3-a456-426614174000","name":"alice"}')
        test = response(body=b'{"id":"123e4567-e89b-42d3-a456-426614174999","name":"alice"}')
        diff = semantic_diff(baseline, test)
        self.assertEqual(diff.similarity, 1.0)


class ValidatorTests(unittest.TestCase):
    def test_reflection_requires_unencoded_canary(self):
        canary = "rek<xss>"
        baseline = response(body=b"normal")
        candidate = reflected_xss(baseline, response(body=b"<p>rek<xss></p>", evidence=2), canary)
        self.assertEqual(candidate.verdict, Verdict.CANDIDATE)
        self.assertIn("browser", candidate.required_next_validation.lower())
        encoded = reflected_xss(baseline, response(body=b"<p>rek&lt;xss&gt;</p>", evidence=2), canary)
        self.assertEqual(encoded.verdict, Verdict.OBSERVATION)
        negative = reflected_xss(baseline, response(body=b"nothing", evidence=2), canary)
        self.assertEqual(negative.verdict, Verdict.NEGATIVE)

    def test_sql_error_must_be_new_differential(self):
        baseline = response(body=b"normal results")
        candidate = error_based_sqli(
            baseline, response(500, b"sqlite3.OperationalError: syntax error", evidence=2)
        )
        self.assertEqual(candidate.verdict, Verdict.CANDIDATE)
        self.assertIn("not proof", candidate.rationale)
        existing = error_based_sqli(
            response(body=b"sqlite3.OperationalError: syntax error"),
            response(body=b"sqlite3.OperationalError: syntax error", evidence=2),
        )
        self.assertEqual(existing.verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(error_based_sqli(baseline, response(body=b"normal", evidence=2)).verdict, Verdict.NEGATIVE)

    def test_cors_variants(self):
        candidate = cors_cross_origin("https://outside.invalid", response(
            headers={"Access-Control-Allow-Origin": "https://outside.invalid", "Access-Control-Allow-Credentials": "true"}
        ))
        self.assertEqual(candidate.verdict, Verdict.CANDIDATE)
        wildcard = cors_cross_origin("https://outside.invalid", response(
            headers={"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
        ))
        self.assertEqual(wildcard.verdict, Verdict.OBSERVATION)
        self.assertEqual(cors_cross_origin("https://outside.invalid", response()).verdict, Verdict.NEGATIVE)

    def test_redirect_variants(self):
        candidate = open_redirect(
            "https://example.com/redirect", "https://outside.invalid/",
            response(302, headers={"Location": "https://outside.invalid/"}),
        )
        self.assertEqual(candidate.verdict, Verdict.CANDIDATE)
        self.assertEqual(open_redirect(
            "https://example.com/redirect", "https://outside.invalid/",
            response(302, headers={"Location": "/home"}, evidence=2),
        ).verdict, Verdict.NEGATIVE)
        unrelated_sso = open_redirect(
            "https://example.com/login?ref=https%3A%2F%2Foutside.invalid%2F", "https://outside.invalid/",
            response(302, headers={"Location": "https://sso.example.net/gateway?state=abc"}, evidence=2),
        )
        self.assertEqual(unrelated_sso.verdict, Verdict.OBSERVATION)
        self.assertIn("not to the external origin supplied", unrelated_sso.rationale)

    def test_security_headers_are_observations_not_vulnerabilities(self):
        results = security_controls("https://example.com", response())
        self.assertTrue(results)
        self.assertTrue(all(item.verdict == Verdict.OBSERVATION for item in results))
        self.assertTrue(all(item.severity == "info" for item in results))

    def test_authorization_requires_control_and_private_data(self):
        own = response(body=b'{"id":2,"email":"bob@synthetic.rek"}')
        cross = response(body=b'{"id":2,"email":"bob@synthetic.rek"}', evidence=2)
        candidate = authorization_comparison(own, cross, ["bob@synthetic.rek"])
        self.assertEqual(candidate.verdict, Verdict.CANDIDATE)
        denied = authorization_comparison(own, response(403, b"forbidden", evidence=2))
        self.assertEqual(denied.verdict, Verdict.NEGATIVE)
        ambiguous = authorization_comparison(
            response(body=b'{"public":true}'), response(body=b'{"public":true}', evidence=2)
        )
        self.assertEqual(ambiguous.verdict, Verdict.INCONCLUSIVE)


if __name__ == "__main__":
    unittest.main()
