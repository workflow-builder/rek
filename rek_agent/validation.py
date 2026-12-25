"""Independent, deterministic reproduction validators for candidate findings.

Validators never ask the generating model whether a finding is valid and never
create another finding. They replay the smallest captured experiment, run a
baseline or control, and return evidence-linked results for operator review.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .experiments import (
    ResponseSpec, cors_cross_origin, error_based_sqli, open_redirect, reflected_xss,
)
from .http_client import HttpRequest, ResearchHttpClient


@dataclass
class ValidationResult:
    verdict: str
    rationale: str
    next_step: str = ""
    baseline_evidence_id: Optional[int] = None
    test_evidence_id: Optional[int] = None
    control_evidence_id: Optional[int] = None
    checks: list[dict] = field(default_factory=list)


def _replace_query_value(url: str, old: str, new: str) -> Optional[str]:
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    output = []
    for key, value in query:
        if not replaced and value == old:
            value = new
            replaced = True
        output.append((key, value))
    if not replaced:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(output), parts.fragment))


def _parameter_value(url: str, predicate) -> Optional[str]:
    for _, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if predicate(value):
            return value
    return None


class CandidateValidator:
    def __init__(self, http: ResearchHttpClient, browser_factory=None):
        self.http = http
        self.browser_factory = browser_factory

    def _execute(self, request: dict, url: Optional[str] = None, headers: Optional[dict] = None):
        response = self.http.request(HttpRequest(
            method=request.get("method", "GET"), url=url or request["url"],
            headers=dict(request.get("headers", {})) if headers is None else headers,
            body=request.get("body", b""), follow_redirects=False,
        ), agent_id="independent-validator", task_id="candidate-validation")
        return ResponseSpec(
            response.status, response.headers, response.body,
            response.evidence_id, response.elapsed_ms,
        )

    def validate(self, finding: dict) -> ValidationResult:
        evidence_id = finding.get("evidence_id")
        if not evidence_id:
            return ValidationResult("inconclusive", "No captured evidence is linked to this candidate.")
        try:
            request = self.http.recorder.replay_request(evidence_id)
        except Exception as exc:
            return ValidationResult("inconclusive", f"The captured request cannot be replayed: {exc}")
        root = finding.get("root_cause") or ""
        if root == "unvalidated-redirect-target":
            return self._redirect(finding, request)
        if root == "reflected-output-without-context-encoding":
            return self._xss(finding, request)
        if root == "database-error-on-syntax-variation":
            return self._sqli(finding, request)
        if root == "origin-reflection-with-credentials":
            return self._cors(finding, request)
        return ValidationResult(
            "inconclusive",
            f"No independent active validator is registered for {root or finding.get('title', 'this candidate')}. "
            "The evidence quote still requires operator reproduction.",
            next_step="Reproduce the captured request and establish security impact manually.",
        )

    def _redirect(self, finding: dict, request: dict) -> ValidationResult:
        expected_host = (urlsplit(finding.get("evidence", "")).hostname or "").lower()
        destination = _parameter_value(
            request["url"],
            lambda value: value.startswith(("http://", "https://")) and (
                not expected_host or (urlsplit(value).hostname or "").lower() == expected_host
            ),
        )
        if not destination:
            return ValidationResult("inconclusive", "The captured redirect request has no absolute destination parameter.")
        control_url = _replace_query_value(request["url"], destination, "/rek-validation-control")
        test = self._execute(request)
        control = self._execute(request, url=control_url)
        test_result = open_redirect(request["url"], destination, test)
        control_result = open_redirect(request["url"], destination, control)
        reproduced = test_result.verdict.value == "candidate" and control_result.verdict.value == "negative"
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                "The supplied external destination was reproduced while a same-origin control did not redirect externally."
                if reproduced else
                f"The redirect comparison did not cleanly reproduce: test={test_result.verdict.value}, "
                f"control={control_result.verdict.value}."
            ),
            next_step=test_result.required_next_validation,
            test_evidence_id=test.evidence_id, control_evidence_id=control.evidence_id,
            checks=[{"test": test_result.rationale}, {"control": control_result.rationale}],
        )

    def _xss(self, finding: dict, request: dict) -> ValidationResult:
        canary = finding.get("evidence", "")
        baseline_url = _replace_query_value(request["url"], canary, "rek-validation-baseline")
        if not baseline_url:
            return ValidationResult("inconclusive", "The reflected canary could not be tied to a captured query parameter.")
        test = self._execute(request)
        baseline = self._execute(request, url=baseline_url)
        result = reflected_xss(baseline, test, canary)
        if self.browser_factory and result.verdict.value == "candidate":
            from .browser_validation import BrowserProofValidator
            browser_request = dict(request)
            browser_request["_response_body"] = test.text
            return BrowserProofValidator(self.browser_factory).reflected_xss(
                finding, browser_request, baseline.evidence_id, test.evidence_id,
            )
        reproduced = result.verdict.value == "candidate"
        return ValidationResult(
            "reproduced" if reproduced else result.verdict.value,
            (
                "The unique canary was absent from a fresh baseline and reflected unencoded on independent replay."
                if reproduced else f"Independent reflection replay returned {result.verdict.value}: {result.rationale}"
            ),
            next_step=result.required_next_validation,
            baseline_evidence_id=baseline.evidence_id, test_evidence_id=test.evidence_id,
            checks=[{"differential": result.rationale}],
        )

    def _sqli(self, finding: dict, request: dict) -> ValidationResult:
        probe = _parameter_value(request["url"], lambda value: value == "'")
        if probe is None:
            return ValidationResult("inconclusive", "The captured syntax probe could not be tied to a query parameter.")
        baseline_url = _replace_query_value(request["url"], probe, "rek-validation-baseline")
        test = self._execute(request)
        baseline = self._execute(request, url=baseline_url)
        result = error_based_sqli(baseline, test)
        reproduced = result.verdict.value == "candidate"
        return ValidationResult(
            "reproduced" if reproduced else result.verdict.value,
            (
                "A fresh baseline was clean and the same bounded syntax probe reproduced the database-error differential."
                if reproduced else f"Independent SQL differential returned {result.verdict.value}: {result.rationale}"
            ),
            next_step=result.required_next_validation,
            baseline_evidence_id=baseline.evidence_id, test_evidence_id=test.evidence_id,
            checks=[{"differential": result.rationale}],
        )

    def _cors(self, finding: dict, request: dict) -> ValidationResult:
        headers = dict(request.get("headers", {}))
        origin_key = next((key for key in headers if key.lower() == "origin"), None)
        if not origin_key:
            return ValidationResult("inconclusive", "The captured CORS request has no Origin header.")
        first_origin = headers[origin_key]
        control_headers = dict(headers)
        control_headers[origin_key] = "https://control.rek.invalid"
        test = self._execute(request)
        control = self._execute(request, headers=control_headers)
        first = cors_cross_origin(first_origin, test)
        second = cors_cross_origin(control_headers[origin_key], control)
        reproduced = first.verdict.value == "candidate" and second.verdict.value == "candidate"
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                "Two distinct untrusted origins were independently reflected with credential support."
                if reproduced else
                f"Origin reflection was not consistently reproduced: first={first.verdict.value}, "
                f"second={second.verdict.value}."
            ),
            next_step=first.required_next_validation or second.required_next_validation,
            test_evidence_id=test.evidence_id, control_evidence_id=control.evidence_id,
            checks=[{"first_origin": first.rationale}, {"second_origin": second.rationale}],
        )
