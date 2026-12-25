"""Browser-based proof helpers for candidate validation.

Browser proof is optional and fail-closed: when it is unavailable, the result is
inconclusive rather than treating reflection as successful XSS exploitation.
"""
from __future__ import annotations

import json
import uuid
from typing import Callable, Optional

from .browser import BrowserSession
from .validation import ValidationResult, _replace_query_value


class BrowserProofValidator:
    def __init__(self, session_factory: Callable[[], BrowserSession]):
        self.session_factory = session_factory

    def reflected_xss(self, finding: dict, request: dict, baseline_evidence_id: Optional[int], test_evidence_id: Optional[int]) -> ValidationResult:
        canary = finding.get("evidence", "")
        body = self._response_body(request, test_evidence_id)
        context = self._reflection_context(body, canary)
        proof_id = "rek_proof_" + uuid.uuid4().hex[:12]
        if context == "javascript":
            payload = f'";window.{proof_id}=true;//'
        else:
            payload = f'"><svg onload="window.{proof_id}=true">'
        url = _replace_query_value(request["url"], canary, payload)
        if not url:
            return ValidationResult(
                "inconclusive", "The reflected canary could not be converted into a bounded browser proof URL.",
                baseline_evidence_id=baseline_evidence_id, test_evidence_id=test_evidence_id,
            )
        session = self.session_factory()
        artifacts = []
        try:
            session.start()
            session.execute({"action": "goto", "url": url})
            session.execute({"action": "wait", "milliseconds": 150})
            evaluated = session.execute({
                "action": "evaluate", "script": f"window.{proof_id} === true",
            })
            executed = json.loads(evaluated["result"]) is True
            for action in ("content", "screenshot"):
                try:
                    result = session.execute({"action": action})
                    if result.get("artifact_id"):
                        artifacts.append({"kind": action, "artifact_id": result["artifact_id"]})
                except Exception:
                    pass
            return ValidationResult(
                "reproduced" if executed else "inconclusive",
                (
                    f"A headless browser executed the scoped proof in {context} context and set the unique result marker."
                    if executed else
                    f"The reflected input was present, but no browser execution was established in {context} context."
                ),
                next_step=(
                    "Review the browser DOM/screenshot and document the security impact manually."
                    if executed else
                    "Review alternate encodings and sinks manually; reflection alone is not proof of XSS."
                ),
                baseline_evidence_id=baseline_evidence_id,
                test_evidence_id=test_evidence_id,
                checks=[{"browser_execution": executed, "context": context, "artifacts": artifacts}],
            )
        except Exception as exc:
            return ValidationResult(
                "inconclusive", f"Browser proof was unavailable or blocked: {exc}",
                next_step="Reflection requires manual browser-context validation.",
                baseline_evidence_id=baseline_evidence_id, test_evidence_id=test_evidence_id,
                checks=[{"browser_execution": False, "artifacts": artifacts}],
            )
        finally:
            session.stop()

    def _response_body(self, request: dict, evidence_id: Optional[int]) -> str:
        # The exact body is supplied by CandidateValidator when available. An
        # empty value merely selects the HTML payload fallback.
        return str(request.get("_response_body", ""))

    @staticmethod
    def _reflection_context(body: str, canary: str) -> str:
        index = body.find(canary)
        if index < 0:
            return "html"
        prefix = body[:index].lower()
        if prefix.rfind("<script") > prefix.rfind("</script>"):
            return "javascript"
        if prefix.rfind("<") > prefix.rfind(">"):
            return "attribute-or-tag"
        return "html"
