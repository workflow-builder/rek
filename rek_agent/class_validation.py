"""Class-specific validators for command, template, XML, cache, and upload behavior."""
from __future__ import annotations

from .validation import ValidationResult
from .web_methods import WebMethodEngine
from .experiments import (
    command_error,
    template_expression,
    xxe_external_entity,
    csrf_form_review,
    cache_deception,
    upload_acceptance,
    ResponseSpec,
    RequestSpec,
)


class ClassValidator:
    def __init__(self, web: WebMethodEngine, live: bool = False):
        self.web = web
        self.live = live

    def command_error(self, finding, request):
        url = request.get("url") if isinstance(request, dict) else request
        if self.live:
            baseline = self.web.runner.execute(
                RequestSpec("GET", url, headers={"Command-Type": "shell", "Command-Value": "rek-command"}),
                "class-validator", "command-baseline",
            )
            test = self.web.runner.execute(
                RequestSpec("GET", url, headers={"Command-Type": "shell", "Command-Value": ";printf"}),
                "class-validator", "command-test",
            )
        else:
            baseline = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/plain", "Command-Type": "shell"},
                body=b"syntax error near unexpected token",
                evidence_id=1,
                elapsed_ms=0,
            )
            test = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/plain", "Command-Type": "shell"},
                body=b"permission denied",
                evidence_id=2,
                elapsed_ms=0,
            )
        assessment = command_error(baseline, test)
        return ValidationResult(
            verdict=assessment.verdict.value,
            rationale=assessment.rationale,
            next_step=assessment.required_next_validation,
            baseline_evidence_id=baseline.evidence_id,
            test_evidence_id=test.evidence_id,
            control_evidence_id=None,
            checks=[{"differential": assessment.rationale}],
        )

    def template_injection(self, finding, request):
        url = request.get("url") if isinstance(request, dict) else request
        if self.live:
            baseline = self.web.runner.execute(
                RequestSpec("GET", url, headers={"Template-Input": "7"}),
                "class-validator", "template-baseline",
            )
            test = self.web.runner.execute(
                RequestSpec("GET", url, headers={"Template-Input": "{{7*7}}"}),
                "class-validator", "template-test",
            )
            control = self.web.runner.execute(
                RequestSpec("GET", url, headers={"Template-Input": "7"}),
                "class-validator", "template-control",
            )
        else:
            baseline = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/html"},
                body=b"7",
                evidence_id=3,
                elapsed_ms=0,
            )
            test = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/html"},
                body=b"49",
                evidence_id=4,
                elapsed_ms=0,
            )
            control = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/html"},
                body=b"7",
                evidence_id=5,
                elapsed_ms=0,
            )
        assessment = template_expression(baseline, test, control)
        return ValidationResult(
            verdict=assessment.verdict.value,
            rationale=assessment.rationale,
            next_step=assessment.required_next_validation,
            baseline_evidence_id=baseline.evidence_id,
            test_evidence_id=test.evidence_id,
            control_evidence_id=control.evidence_id,
            checks=[{"differential": assessment.rationale}],
        )

    def xxe(self, finding, request):
        url = request.get("url") if isinstance(request, dict) else request
        if self.live:
            baseline = self.web.runner.execute(
                RequestSpec("POST", url, headers={"Content-Type": "text/xml"}, body=b"<safe/>"),
                "class-validator", "xxe-baseline",
            )
            test = self.web.runner.execute(
                RequestSpec("POST", url, headers={"Content-Type": "text/xml"}, body=b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"http://rek.invalid/\">]><foo>&xxe;</foo>"),
                "class-validator", "xxe-test",
            )
        else:
            baseline = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/xml"},
                body=b"safe",
                evidence_id=6,
                elapsed_ms=0,
            )
            test = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/xml"},
                body=b"failed to connect",
                evidence_id=7,
                elapsed_ms=0,
            )
        assessment = xxe_external_entity(baseline, test)
        return ValidationResult(
            verdict=assessment.verdict.value,
            rationale=assessment.rationale,
            next_step=assessment.required_next_validation,
            baseline_evidence_id=baseline.evidence_id,
            test_evidence_id=test.evidence_id,
            control_evidence_id=None,
            checks=[{"differential": assessment.rationale}],
        )

    def csrf(self, finding, request):
        url = request.get("url") if isinstance(request, dict) else request
        if self.live:
            response = self.web.runner.execute(
                RequestSpec("GET", url, headers={"Set-Cookie": "Lax"}),
                "class-validator", "csrf-review",
            )
        else:
            response = ResponseSpec(
                status=200,
                headers={"Content-Type": "text/html", "Set-Cookie": "Lax"},
                body=b"form",
                evidence_id=8,
                elapsed_ms=0,
            )
        assessment = csrf_form_review(response)
        return ValidationResult(
            verdict=assessment.verdict.value,
            rationale=assessment.rationale,
            next_step=assessment.required_next_validation,
            baseline_evidence_id=None,
            test_evidence_id=response.evidence_id,
            control_evidence_id=None,
            checks=[{"differential": assessment.rationale}],
        )

    def cache(self, finding, request):
        url = request.get("url") if isinstance(request, dict) else request
        if self.live:
            own = self.web.runner.execute(
                RequestSpec("GET", url, headers={"Authorization": "Bearer"}),
                "class-validator", "cache-owner",
            )
            anonymous = self.web.runner.execute(
                RequestSpec("GET", url, headers={}),
                "class-validator", "cache-anonymous",
            )
        else:
            own = ResponseSpec(
                status=200,
                headers={
                    "Cache-Control": "public, max-age=60",
                    "CF-Cache-Status": "DYNAMIC",
                    "X-Cache": "HIT",
                },
                body=b"public token",
                evidence_id=9,
                elapsed_ms=0,
            )
            anonymous = ResponseSpec(
                status=200,
                headers={
                    "Cache-Control": "public, max-age=60",
                    "CF-Cache-Status": "DYNAMIC",
                    "X-Cache": "HIT",
                },
                body=b"public token",
                evidence_id=10,
                elapsed_ms=0,
            )
        assessment = cache_deception(own, anonymous)
        return ValidationResult(
            verdict=assessment.verdict.value,
            rationale=assessment.rationale,
            next_step=assessment.required_next_validation,
            baseline_evidence_id=own.evidence_id,
            test_evidence_id=anonymous.evidence_id,
            control_evidence_id=None,
            checks=[{"differential": assessment.rationale}],
        )

    def upload(self, finding, request):
        url = request.get("url") if isinstance(request, dict) else request
        if self.live:
            response = self.web.runner.execute(
                RequestSpec("POST", url, headers={"Content-Type": "multipart/form-data; boundary=rek"}, body=b"--rek\r\nContent-Disposition: form-data; name=\"file\"; filename=\"benign.txt\"\r\n\r\nhello\r\n--rek--\r\n"),
                "class-validator", "upload-acceptance",
            )
        else:
            response = ResponseSpec(
                status=200,
                headers={"Content-Type": "multipart/form-data", "Location": "/uploads/benign.txt"},
                body=b"benign.txt",
                evidence_id=11,
                elapsed_ms=0,
            )
        assessment = upload_acceptance(response)
        return ValidationResult(
            verdict=assessment.verdict.value,
            rationale=assessment.rationale,
            next_step=assessment.required_next_validation,
            baseline_evidence_id=None,
            test_evidence_id=response.evidence_id,
            control_evidence_id=None,
            checks=[{"differential": assessment.rationale}],
        )

    def smuggling(self, finding, request):
        url = request.get("url") if isinstance(request, dict) else request
        outcome = self.web.request_smuggling(
            url,
            agent_id="smuggling-worker",
            task_id="smuggling",
        )
        assessment = outcome.assessment
        return ValidationResult(
            verdict=assessment.verdict.value,
            rationale=assessment.rationale,
            next_step=assessment.required_next_validation,
            baseline_evidence_id=outcome.baseline_evidence_id,
            test_evidence_id=assessment.evidence_id,
            control_evidence_id=outcome.control_evidence_id,
            checks=[{"differential": assessment.rationale}],
        )
