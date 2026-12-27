"""Independent, deterministic reproduction validators for candidate findings.

Validators never ask the generating model whether a finding is valid and never
create another finding. They replay the smallest captured experiment, run a
baseline or control, and return evidence-linked results for operator review.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from pathlib import Path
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
        if request.get("method") == "LOCAL_EXEC" or request.get("local_bundle") is not None:
            return self._local_exec_replay(finding, request, int(evidence_id))
        if root == "unvalidated-redirect-target":
            return self._redirect(finding, request)
        if root == "reflected-output-without-context-encoding":
            return self._xss(finding, request)
        if root == "database-error-on-syntax-variation":
            return self._sqli(finding, request)
        if root == "origin-reflection-with-credentials":
            return self._cors(finding, request)
        if root == "unvalidated-inner-redirect-target":
            return self._inner_redirect(finding, request)
        if root == "auth-filter-normalization-bypass":
            return self._auth_filter_bypass(finding, request)
        if root == "unauthenticated-api-access":
            return self._unauthenticated_api(finding, request)
        if root == "parameter-or-header-auth-bypass":
            return self._param_header_bypass(finding, request)
        if root == "executed-browser-xss":
            return self._browser_xss(finding, request)
        if root == "template-expression-execution":
            return self._ssti(finding, request)
        if root == "command-arithmetic-evaluation":
            return self._cmdi(finding, request)
        if root == "boolean-sqli-differential":
            return self._boolean_sqli(finding, request)
        if root == "scripted-exploit-proof":
            return self._scripted_exploit(finding, request)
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
        probe = _parameter_value(request["url"], lambda value: "'" in value)
        if probe is None:
            # Header-based probe (e.g., OAuth MAC id): replay original headers vs header with ' removed.
            orig_headers = dict(request.get("headers", {}))
            clean_headers = dict(orig_headers)
            found_header = None
            for key, value in orig_headers.items():
                if "'" in str(value) and key.lower() not in {"user-agent", "cookie"}:
                    found_header = key
                    clean_headers[key] = str(value).replace("'", "rekvalidation")
                    break
            if not found_header:
                return ValidationResult("inconclusive", "The captured syntax probe could not be tied to a query parameter or header.")
            test = self._execute(request, headers=orig_headers)
            baseline = self._execute(request, headers=clean_headers)
            result = error_based_sqli(baseline, test)
            reproduced = result.verdict.value == "candidate"
            return ValidationResult(
                "reproduced" if reproduced else "inconclusive",
                (
                    f"Independent header probe replay reproduced database error differential in header '{found_header}'."
                    if reproduced else f"Header SQL differential not reproduced on replay: {result.rationale}"
                ),
                next_step="Manually verify header-based SQL error differential with controlled probes.",
                baseline_evidence_id=baseline.evidence_id, test_evidence_id=test.evidence_id,
                checks=[{"differential": result.rationale}],
            )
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

    def _inner_redirect(self, finding: dict, request: dict) -> ValidationResult:
        from .experiments import redirect_chain_reaches_host

        destination = _parameter_value(request["url"], lambda value: value.startswith(("http://", "https://")))
        if not destination:
            return ValidationResult("inconclusive", "Captured inner-redirect request has no absolute destination parameter.")
        expected_host = (urlsplit(destination).hostname or "").lower()
        control_url = _replace_query_value(request["url"], destination, "/rek-validation-control")
        reached, test_ev, test_msg = redirect_chain_reaches_host(self.http, request["url"], expected_host)
        control_reached, ctrl_ev, ctrl_msg = redirect_chain_reaches_host(self.http, control_url, expected_host)
        reproduced = reached and not control_reached
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                "The redirect chain reached the supplied external origin on independent replay while the control path stayed in scope."
                if reproduced else
                f"Redirect chain did not reach the supplied external origin ({test_msg}). Control: {ctrl_msg}."
            ),
            next_step="Confirm in an authorized browser that following the URL lands on the external origin.",
            test_evidence_id=test_ev or finding.get("evidence_id"),
            control_evidence_id=ctrl_ev,
            checks=[{"test": test_msg}, {"control": ctrl_msg}],
        )

    def _auth_filter_bypass(self, finding: dict, request: dict) -> ValidationResult:
        import json as _json

        from .researcher import is_success_data

        try:
            detail = _json.loads(finding.get("detail") or "{}")
        except ValueError:
            detail = {}
        variant_url = detail.get("variant_url") or request.get("url", "")
        baseline_url = detail.get("baseline_url") or ""
        if not baseline_url or not variant_url or self.http.scope.check_targets([baseline_url, variant_url]):
            return ValidationResult("inconclusive", "Baseline or variant URL missing or outside scope.")
        headers = {
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept": "application/json, text/plain, */*;q=0.8",
        }
        baseline = self._execute(request, url=baseline_url, headers=headers)
        test = self._execute(request, url=variant_url, headers=headers)
        reproduced = baseline.status in (401, 403) and test.status == 200 and is_success_data(test)
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                f"Independent replay confirmed canonical path HTTP {baseline.status} while normalized variant returned HTTP {test.status} with non-error data."
                if reproduced else
                f"Normalization differential not reproduced: baseline={baseline.status}, variant={test.status} (or variant was an error envelope/SPA shell)."
            ),
            next_step="Confirm what non-public handler data or behavior is exposed by the normalized route.",
            baseline_evidence_id=baseline.evidence_id, test_evidence_id=test.evidence_id,
            checks=[{"baseline_status": baseline.status, "test_status": test.status}],
        )

    def _param_header_bypass(self, finding: dict, request: dict) -> ValidationResult:
        import json as _json

        from .researcher import BROWSER_UA, is_success_data

        try:
            detail = _json.loads(finding.get("detail") or "{}")
        except ValueError:
            detail = {}
        variant_url = detail.get("variant_url") or request.get("url", "")
        baseline_url = detail.get("baseline_url") or ""
        vh = detail.get("variant_headers") if isinstance(detail.get("variant_headers"), dict) else {}
        if not baseline_url or self.http.scope.check_targets([baseline_url, variant_url]):
            return ValidationResult("inconclusive", "Baseline or variant URL missing or outside scope.")
        clean_headers = {"User-Agent": BROWSER_UA, "Accept": "application/json, */*"}
        test_headers = {k: v for k, v in vh.items() if k.lower() in {"origin", "referer", "sid", "sourceid", "x-source-id", "content-type", "accept", "authorization"}}
        if "authorization" in {k.lower() for k in test_headers}:
            for k in list(test_headers):
                if k.lower() == "authorization" and not str(test_headers[k]).startswith("Bearer rek-"):
                    return ValidationResult("inconclusive", "Refusing to replay non-synthetic Authorization header.")
        base = self._execute(request, url=baseline_url, headers=clean_headers)
        test = self._execute(request, url=variant_url, headers=test_headers)
        reproduced = not is_success_data(base) and is_success_data(test)
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                f"Independent replay confirmed baseline non-success ({base.status}) vs alternate-contract success ({test.status}) with non-error data."
                if reproduced else
                f"Alternate-contract differential not reproduced: baseline={base.status} (success={is_success_data(base)}), variant={test.status}."
            ),
            next_step="Verify the returned data is non-public and assess impact without accessing user records.",
            baseline_evidence_id=base.evidence_id, test_evidence_id=test.evidence_id,
            checks=[{"baseline_success": is_success_data(base), "variant_success": is_success_data(test)}],
        )

    @staticmethod
    def _set_query_param(url: str, name: str, value: str) -> str:
        parts = urlsplit(url)
        pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
        pairs.append((name, value))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))

    def _detail(self, finding: dict) -> dict:
        import json as _json

        try:
            d = _json.loads(finding.get("detail") or "{}")
            return d if isinstance(d, dict) else {}
        except ValueError:
            return {}

    def _browser_xss(self, finding: dict, request: dict) -> ValidationResult:
        detail = self._detail(finding)
        poc_url = detail.get("poc_url") or request.get("url", "")
        marker = detail.get("marker_value")
        if not poc_url or marker is None:
            return ValidationResult("inconclusive", "Missing poc_url or marker_value for browser XSS proof.")
        if self.http.scope.check_targets([poc_url]):
            return ValidationResult("inconclusive", "PoC URL is outside approved scope.")
        if self.browser_factory is None:
            return ValidationResult("inconclusive", "Browser unavailable for independent XSS verification; not auto-verifying.")
        import json as _json

        session = self.browser_factory()
        script = f"(window.__rek_xss === {int(marker)})"
        poc_fired = False
        ctrl_fired = False
        artifacts = []
        try:
            session.start()
            session.execute({"action": "goto", "url": poc_url}, timeout=40)
            session.execute({"action": "wait", "milliseconds": 250})
            poc_fired = _json.loads(session.execute({"action": "evaluate", "script": script}).get("result", "false")) is True
            try:
                ss = session.execute({"action": "screenshot"})
                if ss.get("artifact_id"):
                    artifacts.append({"kind": "screenshot", "artifact_id": ss["artifact_id"]})
            except Exception:
                pass
            ctrl_url = detail.get("control_url") or ""
            if ctrl_url and not self.http.scope.check_targets([ctrl_url]):
                session.execute({"action": "goto", "url": ctrl_url}, timeout=40)
                session.execute({"action": "wait", "milliseconds": 200})
                ctrl_fired = _json.loads(session.execute({"action": "evaluate", "script": script}).get("result", "false")) is True
        except Exception as exc:
            return ValidationResult("inconclusive", f"Browser replay failed: {str(exc)[:200]}")
        finally:
            try:
                session.stop()
            except Exception:
                pass
        reproduced = poc_fired and not ctrl_fired
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                "Independent headless Chrome replay executed PoC payload (marker set) while control URL did not execute."
                if reproduced else
                f"Browser replay did not confirm clean XSS proof: poc_fired={poc_fired}, control_fired={ctrl_fired}."
            ),
            next_step="Operator review of PoC URL and victim impact before reporting.",
            test_evidence_id=finding.get("evidence_id"),
            checks=[{"poc_fired": poc_fired, "control_fired": ctrl_fired, "artifacts": artifacts}],
        )

    def _ssti(self, finding: dict, request: dict) -> ValidationResult:
        import random as _random

        from .exploiter import _make_ssti_expr

        detail = self._detail(finding)
        base_url, param, kind = detail.get("base_url"), detail.get("parameter"), detail.get("kind")
        if not base_url or not param or not kind or self.http.scope.check_targets([base_url]):
            return ValidationResult("inconclusive", "Missing SSTI base_url/parameter/kind or out-of-scope URL.")
        rng = _random.Random(secrets.randbits(64))
        a, b = rng.randint(67, 991), rng.randint(53, 983)
        expr = _make_ssti_expr(kind, a, b)
        test_url = self._set_query_param(base_url, param, expr)
        headers = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
        test = self._execute(request, url=test_url, headers=headers)
        ctrl = self._execute(request, url=self._set_query_param(base_url, param, f"{a}*{b}"), headers=headers)
        p = str(a * b)
        ok = test.status == 200 and p in test.text.replace(expr, "") and p not in ctrl.text.replace(f"{a}*{b}", "")
        return ValidationResult(
            "reproduced" if ok else "inconclusive",
            (f"Independent SSTI replay with fresh numbers evaluated {expr} -> {p}." if ok else "Fresh SSTI arithmetic replay did not produce computed product."),
            next_step="Assess template sandbox and safe impact without executing destructive payloads.",
            baseline_evidence_id=ctrl.evidence_id, test_evidence_id=test.evidence_id,
            checks=[{"expr": expr, "product_present": p in test.text}],
        )

    def _cmdi(self, finding: dict, request: dict) -> ValidationResult:
        import random as _random

        from .exploiter import _make_cmd_expr

        detail = self._detail(finding)
        base_url, param, kind = detail.get("base_url"), detail.get("parameter"), detail.get("kind")
        if not base_url or not param or not kind or self.http.scope.check_targets([base_url]):
            return ValidationResult("inconclusive", "Missing command-injection base_url/parameter/kind or out-of-scope URL.")
        rng = _random.Random(secrets.randbits(64))
        a, b = rng.randint(67, 983), rng.randint(59, 977)
        payload = _make_cmd_expr(kind, a, b)
        raw_expr = f"$(({a}*{b}))"
        test_url = self._set_query_param(base_url, param, payload)
        test = self._execute(request, url=test_url, headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*"})
        p = str(a * b)
        ok = test.status == 200 and p in test.text.replace(payload, "").replace(raw_expr, "")
        return ValidationResult(
            "reproduced" if ok else "inconclusive",
            (f"Independent shell arithmetic replay produced computed output {p} via non-destructive $((...)) expansion." if ok else "Shell arithmetic replay did not produce computed output."),
            next_step="Operator review of command context; no shell commands beyond builtin arithmetic were run.",
            test_evidence_id=test.evidence_id,
            checks=[{"payload": payload, "computed_output": p}],
        )

    def _boolean_sqli(self, finding: dict, request: dict) -> ValidationResult:
        from .exploiter import _sim

        detail = self._detail(finding)
        base_url, param = detail.get("base_url"), detail.get("parameter")
        bv, tv, fv = detail.get("base_val", "1"), detail.get("true_val"), detail.get("false_val")
        if not base_url or not param or tv is None or fv is None or self.http.scope.check_targets([base_url]):
            return ValidationResult("inconclusive", "Missing boolean SQLi details or out-of-scope URL.")
        headers = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
        b = self._execute(request, url=self._set_query_param(base_url, param, bv), headers=headers)
        t = self._execute(request, url=self._set_query_param(base_url, param, tv), headers=headers)
        f = self._execute(request, url=self._set_query_param(base_url, param, fv), headers=headers)
        stb, stf, sttf = _sim(t.text, b.text), _sim(f.text, b.text), _sim(t.text, f.text)
        ok = sttf <= 0.88 and (stb > stf + 0.03 or t.status != f.status)
        return ValidationResult(
            "reproduced" if ok else "inconclusive",
            (f"Independent boolean SQLi replay confirmed differential (sim(true,false)={sttf:.3f}, sim(true,base)={stb:.3f}, sim(false,base)={stf:.3f})." if ok else f"Boolean differential not reproduced: {sttf:.3f}, {stb:.3f}, {stf:.3f}."),
            next_step="Confirm impact with non-destructive markers; never harvest customer data.",
            baseline_evidence_id=b.evidence_id, test_evidence_id=t.evidence_id, control_evidence_id=f.evidence_id,
            checks=[{"sim_true_false": round(sttf, 3), "sim_true_base": round(stb, 3), "sim_false_base": round(stf, 3)}],
        )

    def _local_exec_replay(self, finding: dict, request: dict, evidence_id: int) -> ValidationResult:
        from .local_target import replay_local_evidence
        import tempfile as _tempfile

        store = getattr(self.http.recorder, "store", None)
        root = store.root if store is not None else None
        workspace = Path(root).parent / "workspace" if root is not None else Path(_tempfile.mkdtemp(prefix="rek-local-val-"))
        workspace.mkdir(parents=True, exist_ok=True)
        try:
            rep = replay_local_evidence(self.http.recorder, request, workspace, evidence_id)
        except Exception as exc:
            return ValidationResult(
                "inconclusive", f"Independent local sandbox replay failed to execute: {type(exc).__name__}: {str(exc)[:220]}",
                next_step="Check whether referenced input artifacts exist and binary paths remain valid.",
            )
        out = rep["result"]
        oracle = out.get("oracle") or {}
        reproduced = bool(oracle.get("passed"))
        # Require a recorded test step evidence_id that actually exists in graph
        test_eid = rep.get("step_evidence_id")
        if reproduced and (not test_eid or self.http.recorder.graph.get_exchange(int(test_eid)) is None):
            reproduced = False
        detail = self._detail(finding)
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                f"Fresh Seatbelt (network=none, fs-isolated) replay with fresh canary re-executed the recorded bundle and satisfied its stored deterministic oracle: {oracle.get('summary')}"
                if reproduced else
                f"Fresh sandboxed replay did NOT satisfy stored oracle (falsification/instability): {oracle.get('summary')}"
            ),
            next_step=(
                "Operator review of PoC reproduction steps, measured integrity/authenticity impact vs stated threat model, and baseline control."
                if reproduced else
                "Do not report unless manual reproduction shows oracle missed a check or environment differed; explain counterevidence."
            ),
            test_evidence_id=int(test_eid) if test_eid else None,
            control_evidence_id=int(out["evidence_ids"][0]) if out.get("evidence_ids") else None,
            checks=[{
                "fresh_canary": out.get("canary"), "oracle_passed": oracle.get("passed"),
                "steps_executed": len(out.get("steps") or []), "model_claimed_impact": str(detail.get("measured_impact") or "")[:300],
            }] + list(oracle.get("checks") or [])[:12],
        )

    def _scripted_exploit(self, finding: dict, request: dict) -> ValidationResult:
        from .exploit_sandbox import SandboxedExploitRunner

        detail = self._detail(finding)
        script = detail.get("script") or ""
        if not script.strip():
            return ValidationResult("inconclusive", "No script stored with scripted exploit candidate.")
        import tempfile as _tempfile

        store = getattr(self.http.recorder, "store", None)
        root = store.root if store is not None else _tempfile.mkdtemp(prefix="rek-script-val-")
        workspace = Path(root).parent / "workspace" if store is not None else Path(root)
        runner = SandboxedExploitRunner(
            workspace, self.http, artifact_store=None,
            health_monitor=getattr(self.http, "health_monitor", None),
        )
        fresh_canary = "rekfresh" + secrets.token_hex(6)
        try:
            vr = runner.run_script(
                script, canary=fresh_canary, timeout=45,
                agent_id="independent-script-validator", task_id="script-validation",
            )
        except Exception as exc:
            return ValidationResult("inconclusive", f"Sandboxed validator run failed: {str(exc)[:200]}")
        reproduced = bool(vr["exploited"] and vr["verified_excerpt"] and vr["evidence_id"] is not None)
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                f"Independent sandboxed re-execution with fresh canary produced verified proof ({vr['proof'][:160]})."
                if reproduced else
                f"Fresh sandboxed re-execution did not verify exploit (exploited={vr['exploited']}, verified_excerpt={vr['verified_excerpt']}, blocked={len(vr['blocked_calls'])})."
            ),
            next_step="Operator review of bound PoC exchange and reproduction script artifact.",
            test_evidence_id=vr["evidence_id"],
            checks=[{"fresh_canary": fresh_canary, "requests_made": vr["requests_made"], "verified_excerpt": vr["verified_excerpt"]}],
        )

    def _unauthenticated_api(self, finding: dict, request: dict) -> ValidationResult:
        from .researcher import BROWSER_UA, is_success_data

        clean_headers = {"User-Agent": BROWSER_UA, "Accept": "application/json, text/plain, */*;q=0.8"}
        bad_headers = {**clean_headers, "Authorization": "Bearer rek-validation-invalid-token"}
        unauth = self._execute(request, headers=clean_headers)
        invalid_auth = self._execute(request, headers=bad_headers)
        reproduced = is_success_data(unauth) and invalid_auth.status in (401, 403)
        return ValidationResult(
            "reproduced" if reproduced else "inconclusive",
            (
                "Unauthenticated replay returned non-error data while an invalid bearer token was rejected."
                if reproduced else
                f"Unauthenticated-vs-invalid-auth differential not reproduced: unauth={unauth.status}, invalid_auth={invalid_auth.status}."
            ),
            next_step="Verify the data returned without authentication is non-public before assessing impact.",
            baseline_evidence_id=invalid_auth.evidence_id, test_evidence_id=unauth.evidence_id,
            checks=[{"unauth_status": unauth.status, "invalid_auth_status": invalid_auth.status}],
        )
