"""Typed research experiments, semantic diffs and deterministic validators."""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from enum import Enum
from typing import Optional
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from .http_client import HttpRequest, ResearchHttpClient


class Verdict(str, Enum):
    NEGATIVE = "negative"
    OBSERVATION = "observation"
    CANDIDATE = "candidate"
    REPRODUCED = "reproduced"
    INCONCLUSIVE = "inconclusive"


@dataclass
class RequestSpec:
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    context: str = "default"

    def normalized(self, include_values: bool = True) -> dict:
        parts = urlsplit(self.url)
        query = parse_qsl(parts.query, keep_blank_values=True)
        if not include_values:
            query = [(key, "") for key, _ in query]
        headers = {
            key.lower(): value for key, value in self.headers.items()
            if key.lower() not in {
                "authorization", "cookie", "proxy-authorization", "user-agent", "content-length",
                "x-request-id", "x-correlation-id", "date",
            }
        }
        return {
            "method": self.method.upper(), "scheme": parts.scheme.lower(),
            "host": (parts.hostname or "").lower(), "port": parts.port,
            "path": parts.path or "/", "query": sorted(query),
            "headers": sorted(headers.items()), "body": self.body.decode("utf-8", "replace"),
            "context": self.context,
        }

    def fingerprint(self, include_values: bool = True) -> str:
        raw = json.dumps(self.normalized(include_values), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()


@dataclass
class ResponseSpec:
    status: int
    headers: dict
    body: bytes
    evidence_id: int
    elapsed_ms: float = 0

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str, default: str = "") -> str:
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default

    def normalized_body(self) -> str:
        text = self.text
        try:
            value = json.loads(text)
            return json.dumps(_normalize_json(value), sort_keys=True, separators=(",", ":"))
        except (ValueError, TypeError):
            pass
        text = re.sub(r"(?i)(?:nonce|token|csrf|requestverificationtoken)([\"'\s:=]+)[a-z0-9._~+/=-]{8,}", r"\1<dynamic>", text)
        text = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", "<uuid>", text, flags=re.I)
        text = re.sub(r"\b20\d{2}-\d{2}-\d{2}[T ][0-9:.]+Z?\b", "<timestamp>", text)
        text = re.sub(r"\b[0-9a-f]{24,}\b", "<long-id>", text, flags=re.I)
        return re.sub(r"\s+", " ", text).strip()


@dataclass
class SemanticDiff:
    status_changed: bool
    changed_headers: dict
    similarity: float
    test_only_fragments: list[str]


@dataclass
class Assessment:
    verdict: Verdict
    title: str
    severity: str
    confidence: float
    rationale: str
    evidence: str = ""
    evidence_id: Optional[int] = None
    required_next_validation: str = ""
    root_cause: str = ""
    detail: dict = field(default_factory=dict)

    def finding_detail(self) -> str:
        return json.dumps({
            "description": self.rationale,
            "impact": self.required_next_validation or self.rationale,
            "limitations": "Automated experiment assessment; independent reproduction is required.",
            "required_next_validation": self.required_next_validation,
            "root_cause": self.root_cause,
            "confidence": self.confidence,
            **self.detail,
        }, ensure_ascii=False)


@dataclass
class Experiment:
    name: str
    baseline: RequestSpec
    test: RequestSpec
    control: Optional[RequestSpec] = None


@dataclass
class ExperimentResponses:
    baseline: ResponseSpec
    test: ResponseSpec
    control: Optional[ResponseSpec] = None


SQL_ERRORS = re.compile(
    r"(?i)(sql syntax|syntax error.*sql|sqlite(?:3)?(?:\.| )|mysql(?: server)?|postgresql|"
    r"ora-\d{4}|odbc|jdbc|pdoexception|unclosed quotation mark|quoted string not properly terminated|"
    r"sqlstate\[|database error|invalid query)"
)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I)
NUMERIC_ID_RE = re.compile(r"(?<=/)\d+(?=/|$)")
SENSITIVE_KEYS = re.compile(r"(?i)(email|password|token|secret|ssn|private|address|phone|tenant)")


def _normalize_json(value):
    if isinstance(value, dict):
        return {key: _normalize_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalize_json(item) for item in value]
    if isinstance(value, str):
        if UUID_RE.fullmatch(value):
            return "<uuid>"
        if re.fullmatch(r"[0-9a-f]{24,}", value, re.I):
            return "<long-id>"
    return value


def semantic_diff(baseline: ResponseSpec, test: ResponseSpec) -> SemanticDiff:
    interesting = {
        "content-type", "location", "access-control-allow-origin", "access-control-allow-credentials",
        "content-security-policy", "set-cookie", "www-authenticate", "x-frame-options",
    }
    changed = {}
    for name in interesting:
        before = baseline.header(name)
        after = test.header(name)
        if before != after:
            changed[name] = {"baseline": before, "test": after}
    first = baseline.normalized_body()
    second = test.normalized_body()
    similarity = SequenceMatcher(None, first, second).ratio() if first or second else 1.0
    fragments = []
    if second and second != first:
        # Bounded fragments useful for new error/signature detection.
        for line in test.text.splitlines():
            normalized = re.sub(r"\s+", " ", line).strip()
            if normalized and normalized not in first and len(normalized) <= 2000:
                fragments.append(normalized)
    return SemanticDiff(baseline.status != test.status, changed, similarity, fragments[:20])


def reflected_xss(
    baseline: ResponseSpec, test: ResponseSpec, canary: str,
) -> Assessment:
    if not canary or len(canary) < 6:
        raise ValueError("a unique canary of at least six characters is required")
    if canary in baseline.text:
        return Assessment(
            Verdict.INCONCLUSIVE, "Reflection control failed", "info", 0,
            "The baseline already contains the canary.", evidence_id=test.evidence_id,
        )
    escaped = canary.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    if canary not in test.text:
        if escaped != canary and escaped in test.text:
            return Assessment(
                Verdict.OBSERVATION, "Canary reflected after encoding", "info", 0.7,
                "Reflection is encoded in the observed context; no execution is established.",
                evidence=escaped, evidence_id=test.evidence_id,
            )
        return Assessment(
            Verdict.NEGATIVE, "No canary reflection", "info", 0.8,
            "The test response does not reflect the canary.", evidence_id=test.evidence_id,
        )
    content_type = test.header("Content-Type").lower()
    nosniff = "nosniff" in test.header("X-Content-Type-Options").lower()
    non_html_mime = (
        "json" in content_type
        or content_type.startswith("text/plain")
        
        or (nosniff and content_type and "html" not in content_type and "xml" not in content_type)
    )
    if non_html_mime:
        return Assessment(
            Verdict.NEGATIVE, "Unencoded canary in non-HTML response MIME type", "info", 0.9,
            f"Canary appeared unencoded, but the response Content-Type is '{content_type or 'unspecified'}' "
            "which browsers do not parse as HTML markup.",
            evidence=canary, evidence_id=test.evidence_id,
        )
    context = _reflection_context(test.text, canary)
    return Assessment(
        Verdict.CANDIDATE, f"Unencoded reflection in {context} context", "medium", 0.55,
        "A unique canary is reflected without output encoding. Reflection alone does not prove XSS.",
        evidence=canary, evidence_id=test.evidence_id,
        required_next_validation="Validate browser execution and a concrete security impact in an authorized browser context.",
        root_cause="reflected-output-without-context-encoding",
        detail={"reproduction": [
            "Capture the baseline response without the canary.",
            "Submit the unique canary and locate its exact response context.",
            "Use the browser evidence to determine whether a sensitive sink is reached.",
        ]},
    )


def _reflection_context(body: str, canary: str) -> str:
    index = body.find(canary)
    prefix = body[:index].lower()
    last_script = prefix.rfind("<script")
    if last_script > prefix.rfind("</script>"):
        return "javascript"
    last_tag = max(prefix.rfind("<"), prefix.rfind(">"))
    if last_tag >= 0 and prefix.rfind("<") > prefix.rfind(">"):
        return "attribute-or-tag"
    return "html"


def error_based_sqli(baseline: ResponseSpec, test: ResponseSpec) -> Assessment:
    before = SQL_ERRORS.search(baseline.text)
    after = SQL_ERRORS.search(test.text)
    if not after:
        return Assessment(
            Verdict.NEGATIVE, "No database error differential", "info", 0.75,
            "The test response contains no supported database error signature.", evidence_id=test.evidence_id,
        )
    if before and before.group(0).lower() == after.group(0).lower():
        return Assessment(
            Verdict.INCONCLUSIVE, "Database error already present in baseline", "info", 0.4,
            "The same error family is present before and after the test input.",
            evidence=after.group(0), evidence_id=test.evidence_id,
        )
    diff = semantic_diff(baseline, test)
    if diff.similarity > 0.995 and baseline.status == test.status:
        return Assessment(
            Verdict.INCONCLUSIVE, "Static database error", "info", 0.4,
            "The error appears effectively unchanged from the baseline.",
            evidence=after.group(0), evidence_id=test.evidence_id,
        )
    return Assessment(
        Verdict.CANDIDATE, "Database error differential after syntax probe", "medium", 0.65,
        "A new database error appeared only after the syntax variation. This is a signal, not proof of SQL injection.",
        evidence=after.group(0), evidence_id=test.evidence_id,
        required_next_validation="Use controlled boolean/error comparisons to establish injectable behavior without data extraction.",
        root_cause="database-error-on-syntax-variation",
        detail={"reproduction": [
            "Capture the normal parameter response as the baseline.",
            "Submit the same parameter with the syntax variation.",
            "Compare the new database error and then run an independent control comparison.",
        ]},
    )


def cors_cross_origin(origin: str, response: ResponseSpec) -> Assessment:
    allowed = response.header("Access-Control-Allow-Origin")
    credentials = response.header("Access-Control-Allow-Credentials").lower() == "true"
    if not allowed:
        return Assessment(
            Verdict.NEGATIVE, "No cross-origin permission observed", "info", 0.9,
            "The response has no Access-Control-Allow-Origin permission.", evidence_id=response.evidence_id,
        )
    if allowed == origin and credentials:
        return Assessment(
            Verdict.CANDIDATE, "Arbitrary origin reflected with credential support", "medium", 0.75,
            "An untrusted origin is reflected with credential support. Verify that sensitive data is actually readable cross-origin.",
            evidence=f"Access-Control-Allow-Origin: {allowed}; Access-Control-Allow-Credentials: true",
            evidence_id=response.evidence_id,
            required_next_validation="Read a non-sensitive owned resource from an untrusted origin and establish data sensitivity.",
            root_cause="origin-reflection-with-credentials",
        )
    if allowed == "*" and credentials:
        return Assessment(
            Verdict.OBSERVATION, "Wildcard CORS combined with credential flag", "info", 0.6,
            "Browsers reject credentialed wildcard CORS; this combination needs configuration review, not an automatic vulnerability claim.",
            evidence=f"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
            evidence_id=response.evidence_id,
        )
    return Assessment(
        Verdict.OBSERVATION, "Cross-origin read permission observed", "info", 0.55,
        "A cross-origin permission exists, but sensitive-data exposure and exploit prerequisites are not established.",
        evidence=f"Access-Control-Allow-Origin: {allowed}", evidence_id=response.evidence_id,
        required_next_validation="Determine whether the response contains sensitive information and whether credentials are required.",
        root_cause="permissive-cors",
    )


def open_redirect(original_url: str, destination: str, response: ResponseSpec) -> Assessment:
    if response.status not in (301, 302, 303, 307, 308):
        return Assessment(
            Verdict.NEGATIVE, "No redirect behavior", "info", 0.9,
            f"Expected a redirect but received HTTP {response.status}.", evidence_id=response.evidence_id,
        )
    location = response.header("Location")
    original = urlsplit(original_url)
    target = urlsplit(location)
    supplied = urlsplit(destination)
    # Inner redirect target check: even when the outer Location is a fixed trusted SSO host,
    # an embedded returnUrl/redirect_uri pointing at our supplied external destination is an open-redirect chain.
    if supplied.hostname:
        for _, value in parse_qsl(urlsplit(location).query, keep_blank_values=True):
            decoded = value
            if value.startswith("http%3A") or value.startswith("https%3A"):
                decoded = unquote(value)
            inner = urlsplit(decoded)
            if inner.scheme in {"http", "https"} and (inner.hostname or "").lower() == (supplied.hostname or "").lower():
                return Assessment(
                    Verdict.OBSERVATION, "External URL embedded in intermediate redirect query parameter",
                    "info", 0.6,
                    f"The outer redirect goes to {target.hostname or 'a relative path'} and embeds the supplied external URL "
                    f"({decoded[:140]}) in a query parameter; chain tracing is required to determine whether it is ever navigated to.",
                    evidence=location, evidence_id=response.evidence_id,
                    required_next_validation="Follow the redirect chain with a control parameter and confirm navigation to the supplied external origin.",
                    root_cause="unvalidated-inner-redirect-target",
                )
    if target.scheme in {"http", "https"} and target.hostname and target.hostname != original.hostname:
        supplied = urlsplit(destination)
        if target.hostname != supplied.hostname:
            return Assessment(
                Verdict.OBSERVATION, "External redirect differs from supplied destination", "info", 0.9,
                "The application redirected to another origin, but not to the external origin supplied by the experiment.",
                evidence=location, evidence_id=response.evidence_id,
                required_next_validation="Trace any later redirect separately before claiming an open redirect.",
                root_cause="unrelated-external-redirect",
            )
        return Assessment(
            Verdict.CANDIDATE, "Unvalidated external redirect", "low", 0.8,
            "The application redirects to the external origin supplied by the experiment. The destination was not followed.",
            evidence=location, evidence_id=response.evidence_id,
            required_next_validation="Confirm the redirect in a browser and assess the concrete phishing or authorization-flow impact.",
            root_cause="unvalidated-redirect-target",
        )
    if target.scheme.lower() in {"javascript", "data"}:
        return Assessment(
            Verdict.CANDIDATE, "Redirect to active URL scheme", "medium", 0.65,
            "The redirect target uses a potentially active scheme and requires browser-context validation.",
            evidence=location, evidence_id=response.evidence_id,
            required_next_validation="Validate behavior in an authorized browser without executing sensitive actions.",
            root_cause="active-scheme-redirect",
        )
    return Assessment(
        Verdict.NEGATIVE, "Redirect stays relative or same-origin", "info", 0.85,
        "The observed redirect does not leave the original origin.",
        evidence=location, evidence_id=response.evidence_id,
    )


def redirect_chain_reaches_host(http_client, start_url: str, expected_host: str, max_redirects: int = 5) -> tuple[bool, Optional[int], str]:
    """Trace a redirect chain inside REK's scope gate without ever sending traffic to expected_host.

    Returns (reached_expected_host, last_evidence_id, human-readable trace summary).
    When the chain tries to navigate to an out-of-scope expected_host, REK's scope gate
    raises ScopeViolation *before* sending any request; that exact-host match is proof.
    """
    from .safety import ScopeViolation

    def find_scope_violation(exc):
        seen = set()
        cur = exc
        while cur is not None and id(cur) not in seen:
            seen.add(id(cur))
            if isinstance(cur, ScopeViolation):
                return cur
            cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
        return None

    try:
        resp = http_client.request(
            HttpRequest("GET", start_url, follow_redirects=True, max_redirects=max_redirects),
            agent_id="redirect-chain", task_id="redirect-chain",
        )
    except Exception as exc:  # noqa: BLE001
        sv = find_scope_violation(exc)
        if sv is not None:
            bad_hosts = {part.strip().lower() for part in str(sv).split(":", 1)[-1].split(",") if part.strip()}
            if expected_host.lower() in bad_hosts:
                return True, None, f"Redirect chain attempted to navigate to {expected_host} (blocked by scope gate before sending)."
            return False, None, f"Redirect chain left scope to a different host ({', '.join(sorted(bad_hosts))})."
        return False, None, f"Redirect chain stopped ({type(exc).__name__}: {str(exc)[:140]})."
    final_host = (urlsplit(resp.final_url).hostname or "").lower()
    return final_host == expected_host.lower(), resp.evidence_id, f"Redirect chain ended at {resp.final_url[:160]} (HTTP {resp.status})."


def security_controls(url: str, response: ResponseSpec) -> list[Assessment]:
    checks = []
    if urlsplit(url).scheme == "https" and not response.header("Strict-Transport-Security"):
        checks.append(("Strict-Transport-Security", "HTTPS response lacks HSTS."))
    if not response.header("X-Content-Type-Options"):
        checks.append(("X-Content-Type-Options", "Response lacks MIME-sniffing protection."))
    if not response.header("Content-Security-Policy") and not response.header("X-Frame-Options"):
        checks.append(("frame-ancestors / X-Frame-Options", "No explicit framing control was observed."))
    results = []
    for header, rationale in checks:
        results.append(Assessment(
            Verdict.OBSERVATION, f"Hardening observation: {header}", "info", 0.8,
            rationale + " Missing hardening alone does not establish exploitable impact.",
            evidence=f"missing: {header}", evidence_id=response.evidence_id,
            required_next_validation="Assess whether application behavior creates a concrete attack path.",
            root_cause="missing-security-control",
        ))
    return results


def authorization_comparison(
    own: ResponseSpec, cross: ResponseSpec, private_markers: Optional[list[str]] = None,
) -> Assessment:
    if cross.status in {401, 403, 404, 405}:
        return Assessment(
            Verdict.NEGATIVE, "Cross-identity request denied", "info", 0.85,
            f"The second identity received HTTP {cross.status}.", evidence_id=cross.evidence_id,
        )
    if own.status != cross.status or not 200 <= own.status < 300 or not 200 <= cross.status < 300:
        return Assessment(
            Verdict.INCONCLUSIVE, "Authorization comparison needs review", "info", 0.35,
            f"Status sequence own={own.status}, cross={cross.status} is not a clean control comparison.",
            evidence_id=cross.evidence_id,
        )
    markers = [marker for marker in (private_markers or []) if marker in cross.text]
    same_body = own.normalized_body() == cross.normalized_body()
    sensitive = bool(SENSITIVE_KEYS.search(cross.text))
    if markers or (same_body and sensitive):
        evidence = markers[0] if markers else cross.text[:500]
        return Assessment(
            Verdict.CANDIDATE, "Cross-identity object access returned protected data", "high", 0.8,
            "Two controlled identity contexts produced equivalent successful responses containing private object data.",
            evidence=evidence, evidence_id=cross.evidence_id,
            required_next_validation="Reproduce with operator-owned identities and objects only; confirm ownership and avoid unrelated user data.",
            root_cause="missing-object-authorization",
            detail={"reproduction": [
                "Request the owned object with its authorized test identity and record the baseline.",
                "Request the same object with the second controlled identity.",
                "Compare status and private response fields without enumerating additional objects.",
            ]},
        )
    return Assessment(
        Verdict.INCONCLUSIVE, "Authorization response comparison is ambiguous", "info", 0.35,
        "Successful statuses alone do not demonstrate access to another identity's protected object.",
        evidence_id=cross.evidence_id,
        required_next_validation="Provide a controlled private marker or state comparison to prove unauthorized access.",
        root_cause="authorization-comparison-ambiguous",
    )


COMMAND_ERRORS = re.compile(
    r"(?i)(command not found|syntax error near unexpected token|unexpected token|"
    r"shell error|/bin/(?:ba|z|k)?sh|cmd\.exe|powershell|cannot execute|permission denied)"
)
XML_PARSER_ERRORS = re.compile(
    r"(?i)(external entity|entity.*(?:load|resolve|fetch)|doctype|xml parser|"
    r"failed to (?:load|connect|open)|connection (?:refused|failed)|couldn.t open)"
)


def template_expression(baseline: ResponseSpec, test: ResponseSpec, control: ResponseSpec) -> Assessment:
    marker = re.compile(r"(?<!\d)49(?!\d)")
    if not marker.search(test.text) or marker.search(baseline.text) or marker.search(control.text):
        if marker.search(test.text) and not marker.search(baseline.text) and not marker.search(control.text):
            pass
        else:
            return Assessment(
                Verdict.NEGATIVE, "No template-expression differential", "info", 0.85,
                "The arithmetic result was absent or could not be distinguished from the controls.",
                evidence_id=test.evidence_id,
            )
    if marker.search(test.text) and not marker.search(baseline.text) and not marker.search(control.text):
        return Assessment(
            Verdict.CANDIDATE, "Server-side expression evaluation differential", "medium", 0.6,
            "An arithmetic result appeared only for the template-shaped input and not the literal control. This does not establish code execution.",
            evidence="49", evidence_id=test.evidence_id,
            required_next_validation="Reproduce with a second harmless arithmetic expression and identify the template engine/context without executing commands.",
            root_cause="server-side-template-evaluation",
        )
    return Assessment(
        Verdict.OBSERVATION, "Template expression is reflected without evaluation", "info", 0.8,
        "The template-shaped input did not produce an arithmetic evaluation differential.",
        evidence_id=test.evidence_id,
    )


def command_error(baseline: ResponseSpec, test: ResponseSpec) -> Assessment:
    before = COMMAND_ERRORS.search(baseline.text)
    after = COMMAND_ERRORS.search(test.text)
    if not after:
        return Assessment(
            Verdict.NEGATIVE, "No command-error differential", "info", 0.8,
            "No supported shell or command parser error appeared after the bounded metacharacter probe.",
            evidence_id=test.evidence_id,
        )
    if before and before.group(0).lower() == after.group(0).lower():
        return Assessment(
            Verdict.INCONCLUSIVE, "Command error already present in baseline", "info", 0.4,
            "The same parser error family appeared before and after the probe.",
            evidence=after.group(0), evidence_id=test.evidence_id,
        )
    return Assessment(
        Verdict.CANDIDATE, "Command parser error differential", "low", 0.55,
        "A new shell or command-parser error appeared after a bounded metacharacter probe. This is not proof of command execution.",
        evidence=after.group(0), evidence_id=test.evidence_id,
        required_next_validation="Compare a harmless printf marker with a literal control; do not run destructive commands or read files.",
        root_cause="command-error-on-metacharacter",
    )


def xxe_external_entity(baseline: ResponseSpec, test: ResponseSpec) -> Assessment:
    after = XML_PARSER_ERRORS.search(test.text)
    if not after:
        return Assessment(
            Verdict.NEGATIVE, "No external-entity parser differential", "info", 0.85,
            "No supported external-entity parser error was observed. No external entity was fetched or expanded as proof.",
            evidence_id=test.evidence_id,
        )
    if XML_PARSER_ERRORS.search(baseline.text):
        return Assessment(
            Verdict.INCONCLUSIVE, "XML parser error already present in baseline", "info", 0.4,
            "The parser error family was already present in the baseline.",
            evidence=after.group(0), evidence_id=test.evidence_id,
        )
    return Assessment(
        Verdict.OBSERVATION, "External-entity processing error observed", "info", 0.6,
        "An XML parser error suggests external-entity handling may exist, but no callback or entity expansion proves XXE.",
        evidence=after.group(0), evidence_id=test.evidence_id,
        required_next_validation="Use an operator-approved callback with a unique token to prove an outbound entity fetch; do not read local files or third-party data.",
        root_cause="external-entity-processing-unconfirmed",
    )


def cache_deception(own: ResponseSpec, anonymous: ResponseSpec) -> Assessment:
    cache_headers = " ".join(
        own.header(name) for name in ("Cache-Control", "CF-Cache-Status", "X-Cache", "Age")
    ).lower()
    shared_cache = any(marker in cache_headers for marker in ("public", "hit", "max-age", "s-maxage"))
    sensitive = bool(SENSITIVE_KEYS.search(anonymous.text))
    same_body = own.normalized_body() == anonymous.normalized_body()
    if own.status == anonymous.status == 200 and same_body and sensitive and shared_cache:
        return Assessment(
            Verdict.CANDIDATE, "Owned private response is anonymously cacheable", "high", 0.75,
            "The controlled private response and anonymous response matched with shared-cache indicators. This is limited to an operator-owned object.",
            evidence=anonymous.text[:500], evidence_id=anonymous.evidence_id,
            required_next_validation="Confirm the cache key and anonymity with one controlled private marker; do not access another user's cached data.",
            root_cause="private-response-cache-deception",
        )
    return Assessment(
        Verdict.INCONCLUSIVE, "Cache deception prerequisites not established", "info", 0.4,
        "The anonymous/baseline bodies, sensitivity or shared-cache behavior did not prove cache deception.",
        evidence_id=anonymous.evidence_id,
        required_next_validation="Use only an owned private object and compare cache key, response and cache headers.",
        root_cause="cache-deception-unconfirmed",
    )


def csrf_form_review(response: ResponseSpec) -> Assessment:
    low = response.text.lower()
    has_token = any(marker in low for marker in ("csrf", "xsrf", "requestverificationtoken", "authenticity_token"))
    samesite = response.header("Set-Cookie").lower()
    if has_token or "samesite=strict" in samesite:
        return Assessment(
            Verdict.NEGATIVE, "CSRF controls observed", "info", 0.8,
            "A CSRF token or strict SameSite control was observed in the reviewed response.",
            evidence_id=response.evidence_id,
        )
    return Assessment(
        Verdict.OBSERVATION, "CSRF protection requires browser-flow review", "info", 0.45,
        "No obvious token was found in the reviewed form, but this does not establish a CSRF vulnerability or a state-changing exploit.",
        evidence_id=response.evidence_id,
        required_next_validation="Use an owned account and a synthetic cross-origin form to test the exact state-changing flow and cookie behavior.",
        root_cause="csrf-review-unconfirmed",
    )


def upload_acceptance(response: ResponseSpec) -> Assessment:
    location = response.header("Location")
    if response.status in (200, 201, 202) and location:
        return Assessment(
            Verdict.OBSERVATION, "Benign text upload accepted", "info", 0.55,
            "The server accepted a benign text upload and returned a resource location. Executable impact was not tested or established.",
            evidence=location, evidence_id=response.evidence_id,
            required_next_validation="Confirm the uploaded content type, storage location and access controls without uploading executable content.",
            root_cause="upload-acceptance-unconfirmed",
        )
    return Assessment(
        Verdict.NEGATIVE, "Benign text upload not accepted", "info", 0.8,
        f"The upload returned HTTP {response.status} without an accepted resource location.",
        evidence_id=response.evidence_id,
    )

def root_cause_fingerprint(vulnerability: str, request: RequestSpec) -> str:
    parts = urlsplit(request.url)
    path = UUID_RE.sub("{uuid}", NUMERIC_ID_RE.sub("{id}", parts.path or "/"))
    query_keys = sorted({key for key, _ in parse_qsl(parts.query, keep_blank_values=True)})
    raw = json.dumps({
        "vulnerability": vulnerability, "host": (parts.hostname or "").lower(),
        "path": path, "parameters": query_keys,
    }, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


class ExperimentRunner:
    def __init__(self, http: ResearchHttpClient):
        self.http = http

    def execute(self, spec: RequestSpec, agent_id: str, task_id: str) -> ResponseSpec:
        response = self.http.request(HttpRequest(
            spec.method, spec.url, headers=spec.headers, body=spec.body,
            follow_redirects=False,
        ), agent_id=agent_id, task_id=task_id)
        return ResponseSpec(
            response.status, response.headers, response.body,
            response.evidence_id, response.elapsed_ms,
        )

    def run(self, experiment: Experiment, agent_id: str, task_id: str) -> ExperimentResponses:
        baseline = self.execute(experiment.baseline, agent_id, task_id)
        test = self.execute(experiment.test, agent_id, task_id)
        control = self.execute(experiment.control, agent_id, task_id) if experiment.control else None
        return ExperimentResponses(baseline, test, control)
