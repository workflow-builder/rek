"""Researcher-grade JavaScript/source-map analysis and safe read-only API differentials.

Every network request goes through REK's scoped, rate-limited ResearchHttpClient so
all traffic is scope-checked, throttled and captured as evidence. Candidate claims
are gated behind loyalty-platform-aware false-positive filters (HTTP-200 error envelopes,
SPA fallback shells and Cloudflare challenge pages) and an independent replay.
"""
from __future__ import annotations

import json
import re
import uuid
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from . import advisories
from .experiments import Assessment, RequestSpec, ResponseSpec, Verdict, error_based_sqli
from .http_client import HttpRequest
from .safety import ScopeViolation

BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

STATIC_PATH_RE = re.compile(
    r"^/(?:static|assets|img|images|fonts|css|media|icons)/|\.(?:js|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|webm)(?:\?|$)",
    re.I,
)
API_PATH_HINT = re.compile(
    r"^/(?:v\d+|api|public|auth|oauth|services|servlet|lps|mvs|profile|transactions|settings|"
    r"memberships|orders|wps|promos|offer-sets|eligible-lps|user|statusmatch|optin|nominate|"
    r"airfare|session|sessions|token|tokens|sso|blw)(?:/|$|\?)",
    re.I,
)
# Never perform path-rewriting/traversal probes on routes that can expose customer records.
PII_PATH_RE = re.compile(
    r"/(?:orders?|users?|memberships?|mvs|accounts?|profile|profiles|billing|cards?|transactions?|payments?)(?:/|$|[?;])",
    re.I,
)
CHALLENGE_RE = re.compile(
    r"(just a moment\.\.\.|performing security verification|attention required! \| cloudflare|"
    r"/cdn-cgi/challenge-platform/|cf-error-details)", re.I,
)
SPA_SHELL_RE = re.compile(r'<div[^>]+id=["\'](?:root|app)["\'][^>]*>\s*</div>|<div id=["\']load-overlay["\']', re.I)
ERROR_ENVELOPE_RE = re.compile(
    r'("exception"\s*:\s*\{|"exceptionCode"\s*:|"exceptionMessage"\s*:|'
    r'"errors"\s*:\s*\[\s*\{|AUTH_MISSING|INVALID_TOKEN|Missing required parameter|'
    r"Missing sourceID|Invalid Authorization|sourceID is not valid|"
    r"does not have required permissions|Missing Authentication Token|"
    r'"code"\s*:\s*"(?:UNAUTHORIZED|FORBIDDEN|BAD_REQUEST|AUTH_[A-Z_]+)"|'
    r"User is not authorized to access this resource)",
    re.I,
)
SECRET_PATTERNS = [
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("mac-secret-field", re.compile(r"""["']?(?:macKey|mac_key|macSecret|client_secret|clientSecret|api_secret|apiSecret)["']?\s*[:=]\s*["']([A-Za-z0-9_\-/+=]{16,})["']""")),
]

QUOTED_PATH_RE = re.compile(r"""["'`]((?:/[A-Za-z0-9_][A-Za-z0-9_\-./]{0,140}))(?:[?][A-Za-z0-9_=&%.\-]{0,160})?["'`]""")
ABS_URL_RE = re.compile(r"""https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[A-Za-z0-9_\-./]{0,140})?""")
BASE_URL_RE = re.compile(r"""baseURL\s*:\s*["'](https?://[^"']{5,160})["']""")
ENV_ASSIGN_RE = re.compile(r"""\b(REACT_APP_[A-Z0-9_]+|CREW_[A-Z0-9_]+|API_[A-Z0-9_]+)\s*:\s*["']([^"']{1,220})["']""")
CONCAT_EXPR_RE = re.compile(
    r"""(?:process\.env\.[A-Z0-9_]+|["']/[^"'`]{0,140}["']|["']https?://[^"']{5,160}["'])(?:\s*\+\s*(?:process\.env\.[A-Z0-9_]+|["']/[^"'`]{0,140}["']|["']https?://[^"']{5,160}["'])){1,4}"""
)
PARAMS_BLOCK_RE = re.compile(r"params\s*:\s*\{([^{}]{1,400})\}")
PARAM_NAME_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:")


def _header(headers: dict, name: str) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return str(value)
    return ""


def is_error_envelope(body_text: str) -> bool:
    sample = (body_text or "")[:6000]
    if ERROR_ENVELOPE_RE.search(sample):
        return True
    # JSON bodies carrying an "error" message field for auth/permission failures.
    if re.search(r'"error"\s*:\s*(?:\{[^\n]{0,200}"(?:message|code)"|"[^"]*(?:auth|token|forbidden|unauthor)[^"]*")', sample, re.I):
        return True
    return False


def is_success_data(response) -> bool:
    """True only for real 2xx data responses (never SPA shells, challenge pages or 200 error envelopes)."""
    status = getattr(response, "status", 0)
    if not (200 <= status < 300):
        return False
    headers = getattr(response, "headers", {}) or {}
    if _header(headers, "cf-mitigated"):
        return False
    raw = getattr(response, "body", b"") or b""
    if len(raw) < 30:
        return False
    text = raw.decode("utf-8", errors="replace")
    if CHALLENGE_RE.search(text) or SPA_SHELL_RE.search(text) or is_error_envelope(text):
        return False
    stripped = text.lstrip()
    ct = _header(headers, "content-type").lower()
    if "json" in ct or stripped.startswith(("{", "[")):
        return stripped.startswith(("{", "["))
    # Non-HTML non-JSON payloads (e.g. plain-text config) still need substantive content.
    return not stripped.startswith(("<!DOCTYPE html", "<html")) and len(stripped) >= 40


def verbatim_evidence(response, max_len: int = 140) -> str:
    text = getattr(response, "body", b"").decode("utf-8", errors="replace")
    if text.strip():
        # Return an exact contiguous slice of the captured body so REK's evidence check passes.
        start = max(0, min(len(text) - 1, len(text) - len(text.lstrip())))
        piece = text[start:start + max_len]
        if piece:
            return piece
    for key, value in (getattr(response, "headers", {}) or {}).items():
        if key.lower() not in {"set-cookie", "content-length", "transfer-encoding"}:
            return f"{key}: {value}"[:max_len]
    return ""


class ResearcherToolkit:
    """Deterministic research workflows invoked by ResearchEngine roles."""

    def __init__(self, graph, http, methods):
        self.graph = graph
        self.http = http
        self.methods = methods
        self.scope = http.scope

    def _get(self, url: str, agent_id: str, task_id: str, headers: Optional[dict] = None,
             follow_redirects: bool = False, max_body: int = 8 * 1024 * 1024, max_redirects: int = 3):
        merged = {"User-Agent": BROWSER_UA, "Accept": "application/json, text/html;q=0.9, */*;q=0.8"}
        merged.update(headers or {})
        return self.http.request(
            HttpRequest("GET", url, headers=merged, follow_redirects=follow_redirects,
                        max_redirects=max_redirects, max_body=max_body),
            agent_id=agent_id, task_id=task_id,
        )

    def analyze_app(self, app_url: str, agent_id: str = "js-analyst", task_id: str = "",
                    max_scripts: int = 12, max_maps: int = 2) -> dict:
        """Fetch an observed app and its scripts/maps; extract endpoints, params and advisory leads."""
        errors: list[str] = []
        try:
            page = self._get(app_url, agent_id, task_id, follow_redirects=True)
        except ScopeViolation as exc:
            self.graph.add_fact(
                f"JS analysis of {app_url} stopped at an out-of-scope redirect ({str(exc)[:200]}); redirect target not requested.",
                source="js-analyst", agent_id=agent_id, task_id=task_id,
            )
            return {"url": app_url, "redirect_out_of_scope": True, "endpoints": [], "errors": [str(exc)[:200]]}
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"unable to fetch application URL {app_url}: {exc}") from exc

        final_url = page.final_url or app_url
        parts = urlsplit(final_url)
        app_origin = f"{parts.scheme}://{parts.netloc}"
        html = page.body.decode("utf-8", errors="replace")

        script_urls: list[str] = []
        for src in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
            full = urljoin(final_url, src)
            if self.scope.check_targets([full]):
                continue
            if any(bad in full for bad in ("googletagmanager", "google-analytics", "gtag/js", "onetrust", "newrelic")):
                continue
            if full not in script_urls:
                script_urls.append(full)
        inline_scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S | re.I)
        texts: list[tuple[str, str]] = [("inline-html", t) for t in inline_scripts if t and len(t) < 500_000]
        map_candidates: list[str] = []

        fetched_scripts = 0
        map_count = 0
        app_origins: list[str] = [app_origin]

        def sort_key(u: str) -> tuple[int, int]:
            name = urlsplit(u).path.lower()
            is_vendor = int(any(v in name for v in ("jquery", "bootstrap", "vendor", "polyfill", "runtime", "chunk-vendors")))
            is_main = int(any(v in name for v in ("main", "index", "app", "bundle")))
            return (is_vendor, -is_main)

        prioritized = sorted(script_urls, key=sort_key)
        for script_url in prioritized[:max_scripts]:
            try:
                resp = self._get(script_url, agent_id, task_id, max_body=6 * 1024 * 1024)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"script {script_url[:100]}: {str(exc)[:80]}")
                continue
            if resp.status != 200:
                continue
            fetched_scripts += 1
            text = resp.body.decode("utf-8", errors="replace")
            texts.append((script_url, text))
            for smu in re.findall(r"sourceMappingURL=([^\s*]+)", text[-2000:]):
                smu = smu.strip()
                if not smu or smu.startswith("data:"):
                    continue
                candidate_map = urljoin(script_url, smu)
                if not self.scope.check_targets([candidate_map]) and candidate_map not in map_candidates:
                    map_candidates.append(candidate_map)
            fallback_map = script_url + ".map"
            if fallback_map not in map_candidates and not self.scope.check_targets([fallback_map]):
                map_candidates.append(fallback_map)
            for m in BASE_URL_RE.finditer(text):
                base = m.group(1).rstrip("/")
                if not self.scope.check_targets([base]) and base not in app_origins and len(app_origins) < 8:
                    app_origins.append(base)

        # Source maps from app bundles (sourceMappingURL first, then <bundle>.js.map).
        tried_maps = 0
        seen_map_urls: set[str] = set()
        for map_url in map_candidates:
            if tried_maps >= max_maps:
                break
            if map_url in seen_map_urls or self.scope.check_targets([map_url]):
                continue
            seen_map_urls.add(map_url)
            tried_maps += 1
            try:
                mresp = self._get(map_url, agent_id, task_id, max_body=26 * 1024 * 1024)
            except Exception:  # noqa: BLE001
                continue
            if mresp.status != 200 or mresp.body[:1] not in (b"{", b" "):
                continue
            try:
                mdata = json.loads(mresp.body.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            sources = mdata.get("sources") or []
            contents = mdata.get("sourcesContent") or []
            added = 0
            total_chars = 0
            for idx, src_path in enumerate(sources):
                if added >= 220 or total_chars > 5_000_000:
                    break
                if not isinstance(src_path, str) or "node_modules" in src_path:
                    continue
                content = contents[idx] if idx < len(contents) else None
                if not isinstance(content, str) or not content:
                    continue
                texts.append((f"{script_url}::{src_path}", content))
                total_chars += len(content)
                added += 1
            if added:
                map_count += 1
                self.graph.add_fact(
                    f"Source map analyzed: {map_url} exposed {added} non-vendor application source files (publicly downloadable asset).",
                    source="js-analyst", agent_id=agent_id, task_id=task_id,
                )

        # Extract endpoints, parameters and secret indicators from code texts.
        endpoint_params: dict[str, set[str]] = {}
        endpoint_method: dict[str, str] = {}
        secrets_found: set[str] = set()
        local_params: set[str] = set()
        env_defs: dict[str, str] = {}
        for _label, text in texts:
            for name, value in ENV_ASSIGN_RE.findall(text):
                env_defs.setdefault(name, value)

        def eval_piece(piece: str) -> str:
            piece = piece.strip()
            if piece.startswith(("'", '"')):
                return piece[1:-1]
            name = piece.split(".")[-1]
            return env_defs.get(name, "")

        def consider_endpoint(full: str, nearby: str, default_method: str = "GET") -> None:
            if self.scope.check_targets([full]):
                return
            sp = urlsplit(full)
            if not sp.path or STATIC_PATH_RE.search(sp.path):
                return
            method = default_method
            mm = re.search(r"""method\s*:\s*["']([A-Za-z]+)["']""", nearby)
            if mm:
                method = mm.group(1).upper()
            clean = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
            pnames: set[str] = set()
            for pm in PARAMS_BLOCK_RE.finditer(nearby):
                pnames.update(PARAM_NAME_RE.findall(pm.group(1)))
            for qk, _qv in parse_qsl(sp.query, keep_blank_values=True):
                pnames.add(qk)
            bucket = endpoint_params.setdefault(clean, set())
            bucket.update(p for p in pnames if p and len(p) <= 60)
            endpoint_method.setdefault(clean, method)

        for label, text in texts:
            for pattern_name, pattern in SECRET_PATTERNS:
                for m in pattern.finditer(text):
                    matched = m.group(0)[:80]
                    if "example" in matched.lower() or "xxxx" in matched.lower():
                        continue
                    secrets_found.add(pattern_name)
            for m in PARAMS_BLOCK_RE.finditer(text):
                for name in PARAM_NAME_RE.findall(m.group(1)):
                    local_params.add(name)

            # Resolve JS concatenation expressions using webpack env definitions.
            for cm in CONCAT_EXPR_RE.finditer(text):
                parts_list = [p for p in cm.group(0).split("+") if p.strip()]
                pieces = [eval_piece(p) for p in parts_list]
                if any(not p for p in pieces):
                    continue
                joined = "".join(pieces)
                nearby = text[max(0, cm.start() - 60):cm.end() + 300]
                if joined.startswith("http"):
                    consider_endpoint(joined, nearby)
                elif joined.startswith("/") and not STATIC_PATH_RE.search(joined):
                    for base in list(app_origins)[:5]:
                        consider_endpoint(base.rstrip("/") + joined, nearby)

            # Origins applicable across the whole app (service base URLs + app origin).
            origins = list(app_origins)
            for m in BASE_URL_RE.finditer(text[:400_000]):
                base = m.group(1).rstrip("/")
                if not self.scope.check_targets([base]) and base not in origins and len(origins) < 8:
                    origins.append(base)
            if label != "inline-html" and app_origin not in origins:
                origins.append(app_origin)

            for qm in re.finditer(r"\?([a-zA-Z0-9_]+=[^\"'\s]{0,80}(?:&[a-zA-Z0-9_]+=[^\"'\s]{0,80})*)", text):
                for k, _ in parse_qsl(qm.group(1), keep_blank_values=True):
                    if k:
                        local_params.add(k)

            query_keys = set(local_params)
            for m in QUOTED_PATH_RE.finditer(text):
                path = m.group(1)
                if STATIC_PATH_RE.search(path):
                    continue
                if not API_PATH_HINT.match(path) and path.count("/") < 2:
                    continue
                if re.search(r"\.(?:html?|json|xml|txt|csv|pdf)$", path, re.I) and not API_PATH_HINT.match(path):
                    continue
                if ".." in path or path.startswith("//"):
                    continue
                nearby = text[max(0, m.start() - 80):m.end() + 320]
                for base in origins[:6]:
                    full = base.rstrip("/") + path
                    consider_endpoint(full, nearby)

            # Also harvest full absolute in-scope URLs with query strings.
            for abs_m in ABS_URL_RE.finditer(text):
                full = abs_m.group(0)
                if not STATIC_PATH_RE.search(full):
                    consider_endpoint(full, text[max(0, abs_m.start() - 60):abs_m.end() + 200])

        # Only record GET/unknown read-candidate endpoints as observed endpoint assets for read-only research;
        # known mutating endpoints are still listed in facts as observations but not auto-probed by differentials.
        recorded = 0
        observed_urls = []
        for clean, pnames in sorted(endpoint_params.items()):
            method = endpoint_method.get(clean, "GET")
            data = {"source": "js-analysis", "observed_method": method, "parameters": sorted(pnames)[:25]}
            self.graph.add_asset("endpoint", clean, data)
            recorded += 1
            if method in {"GET", "HEAD"} and not STATIC_PATH_RE.search(urlsplit(clean).path):
                observed_urls.append(clean)

        if recorded:
            self.graph.add_fact(
                f"JS analysis of {app_origin} extracted {recorded} in-scope API endpoint candidates from "
                f"{fetched_scripts} scripts and {map_count} source maps ({len(observed_urls)} GET-observed). "
                f"Observed param names include: {', '.join(sorted(local_params)[:30]) or 'none'}.",
                source="js-analyst", agent_id=agent_id, task_id=task_id,
            )

        # Version-verified component advisories (leads only, never findings).
        components: set[tuple[str, str]] = set()
        for label, text in texts:
            components.update(advisories.extract_components(label if label != "inline-html" else "", text))
        # Also extract component versions from every script URL in HTML, including versioned CDN URLs
        # such as code.jquery.com/jquery-2.2.4.min.js (URL string parsed only; CDN host never fetched).
        all_script_srcs = [urljoin(final_url, src) for src in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)]
        for script_url in script_urls + all_script_srcs:
            components.update(advisories.extract_components(script_url, ""))

        advisory_leads, adv_errors = [], []
        if components:
            try:
                advisory_leads, adv_errors = advisories.lookup_advisories(sorted(components)[:40], max_details=6)
            except Exception as exc:  # noqa: BLE001
                adv_errors = [str(exc)[:120]]
        for lead in advisory_leads:
            aliases = [a for a in lead.get("aliases", []) if a.startswith("CVE-")]
            label = f"{lead['id']}" + (f" / {aliases[0]}" if aliases else "")
            summary = lead.get("summary") or "advisory summary unavailable"
            self.graph.add_fact(
                f"UNVERIFIED advisory lead (version match only, NOT a finding) {label} affecting "
                f"{', '.join(lead['packages'])}: {summary[:160]} (fixed: {', '.join(lead.get('fixed', [])) or 'see advisory'}). "
                f"Must prove the vulnerable API/DOM sink is reachable in context before claiming impact.",
                source="advisory-lead", agent_id=agent_id, task_id=task_id,
            )

        if secrets_found:
            self.graph.add_fact(
                f"Secret-shaped patterns observed in client code for {app_origin}: {', '.join(sorted(secrets_found))}. "
                "Not used for authentication (program rule: leaked credentials must not be used).",
                source="js-analyst", agent_id=agent_id, task_id=task_id,
            )

        return {
            "url": app_url,
            "final_url": final_url,
            "scripts_analyzed": fetched_scripts,
            "source_maps_analyzed": map_count,
            "endpoints_recorded": recorded,
            "observed_get_endpoints": observed_urls[:60],
            "parameter_names": sorted(local_params)[:40],
            "components": [{"name": n, "version": v} for n, v in sorted(components)][:40],
            "advisory_leads": advisory_leads[:14],
            "advisory_errors": adv_errors[:5],
            "secret_pattern_types": sorted(secrets_found),
            "errors": errors[:10],
        }

    def api_differential(
        self, url: str, parameter: Optional[str] = None,
        agent_id: str = "api-differential", task_id: str = "api-differential",
        extra_requests: Optional[list[dict]] = None,
    ) -> object:
        """Read-only GET differential for auth-filter/parameter boundary bypass on observed endpoints."""
        bad = self.scope.check_targets([url])
        if bad:
            raise ScopeViolation("differential URL outside approved scope: " + ", ".join(bad))

        base_headers = {"User-Agent": BROWSER_UA, "Accept": "application/json, text/plain, */*;q=0.8"}
        never_keys = re.compile(r"password|epassword|newpassword|cardnumber|cvv|ssn|secret", re.I)
        identity_keys = re.compile(r"^(?:account|accountnumber|lastname|email)$", re.I)
        safe_extra = []
        for spec in (extra_requests or [])[:4]:
            if not isinstance(spec, dict):
                continue
            query = spec.get("query") or {}
            hdrs = spec.get("headers") or {}
            if not isinstance(query, dict) or not isinstance(hdrs, dict):
                continue
            valid = True
            for k, v in {**query, **hdrs}.items():
                k_s, v_s = str(k), str(v)
                if never_keys.search(k_s) and k_s.lower() not in {"token", "authtoken"}:
                    valid = False
                if identity_keys.search(k_s) and not v_s.lower().startswith(("rek-", "synthetic-")):
                    valid = False
                if len(v_s) > 220 or "\r" in v_s or "\n" in v_s or "\r" in k_s or "\n" in k_s:
                    valid = False
            if not valid:
                continue
            safe_extra.append((query, {str(k): str(v) for k, v in hdrs.items()}))

        try:
            baseline = self._get(url, agent_id, task_id, headers=base_headers)
        except Exception as exc:  # noqa: BLE001
            return self.methods.record(
                Assessment(Verdict.OBSERVATION, "Differential baseline unreachable", "info", 0.4,
                           f"Baseline GET failed: {str(exc)[:160]}", evidence_id=None),
                RequestSpec("GET", url), None, agent_id, task_id,
            )
        baseline_spec = ResponseSpec(baseline.status, baseline.headers, baseline.body, baseline.evidence_id, baseline.elapsed_ms)

        for query, hdrs in safe_extra:
            variant_url = url
            if query:
                parts = urlsplit(url)
                merged_q = dict(parse_qsl(parts.query, keep_blank_values=True))
                merged_q.update({str(k): str(v) for k, v in query.items()})
                variant_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged_q), parts.fragment))
            test_hdrs = {**base_headers, **hdrs}
            try:
                test = self._get(variant_url, agent_id, task_id, headers=test_hdrs)
            except Exception:
                continue
            test_resp = ResponseSpec(test.status, test.headers, test.body, test.evidence_id, test.elapsed_ms)
            err_assess = error_based_sqli(baseline_spec, test_resp)
            if err_assess.verdict == Verdict.CANDIDATE:
                return self.methods.record(
                    err_assess, RequestSpec("GET", variant_url, headers=test_hdrs),
                    None, agent_id, task_id, methodology="api-differential-header-probe",
                    baseline_evidence_id=baseline_spec.evidence_id,
                )
            if is_success_data(test):
                replay_t = self._get(variant_url, agent_id, task_id, headers=test_hdrs)
                replay_b = self._get(url, agent_id, task_id, headers=base_headers)
                if is_success_data(replay_t) and not is_success_data(replay_b):
                    return self.methods.record(
                        Assessment(
                            Verdict.CANDIDATE, "Unauthenticated access with alternate parameter/header contract",
                            "medium", 0.72,
                            f"Observed endpoint rejected baseline unauthenticated request (HTTP {replay_b.status}) "
                            f"but returned non-error, non-SPA data (HTTP {replay_t.status}) with alternate parameter/header combination, reproduced independently.",
                            evidence=verbatim_evidence(replay_t), evidence_id=replay_t.evidence_id,
                            required_next_validation="Confirm the returned content is non-public and security-sensitive without accessing customer accounts.",
                            root_cause="parameter-or-header-auth-bypass",
                            detail={"baseline_url": url, "variant_url": variant_url, "variant_headers": test_hdrs},
                        ),
                        RequestSpec("GET", variant_url, headers=test_hdrs), None, agent_id, task_id,
                        methodology="api-differential", baseline_evidence_id=replay_b.evidence_id,
                    )
        path = urlsplit(url).path or "/"
        is_public_route = path.startswith("/public/") or path.startswith("/static/")
        pii_sensitive = bool(PII_PATH_RE.search(path)) and not path.lower().endswith(("/metadata/schema", "/schema"))

        # 1. Compare clean request vs explicit invalid bearer token (read-only, no user credentials).
        invalid_token = "rek-invalid-" + uuid.uuid4().hex[:8]
        try:
            invalid_auth = self._get(url, agent_id, task_id,
                                     headers={**base_headers, "Authorization": f"Bearer {invalid_token}"})
        except Exception:  # noqa: BLE001
            invalid_auth = None

        if not is_public_route and baseline.status == 200 and invalid_auth is not None and invalid_auth.status in (401, 403):
            # Unauthenticated succeeds while a supplied bearer is validated and rejected -> independent replay check.
            replay_b = self._get(url, agent_id, task_id, headers=base_headers)
            replay_a = self._get(url, agent_id, task_id,
                                 headers={**base_headers, "Authorization": f"Bearer rek-replay-{uuid.uuid4().hex[:8]}"})
            if is_success_data(baseline) and is_success_data(replay_b) and replay_a.status in (401, 403):
                return self.methods.record(
                    Assessment(
                        Verdict.CANDIDATE, "Unauthenticated API access while bearer token is validated",
                        "medium", 0.75,
                        f"Unauthenticated GET returned HTTP 200 with non-error data on a non-public route while an "
                        f"explicitly invalid Bearer token was rejected with HTTP {replay_a.status}, independently reproduced.",
                        evidence=verbatim_evidence(replay_b), evidence_id=replay_b.evidence_id,
                        required_next_validation="Confirm the returned fields are non-public and sensitive without accessing any other user's data.",
                        root_cause="unauthenticated-api-access",
                        detail={"baseline_url": url},
                    ),
                    RequestSpec("GET", url), None, agent_id, task_id, methodology="api-differential",
                    baseline_evidence_id=replay_a.evidence_id,
                )

        # 2. Path-normalization differentials only on non-PII, non-public API paths.
        if pii_sensitive or is_public_route or baseline.status not in (401, 403):
            return self.methods.record(
                Assessment(
                    Verdict.NEGATIVE, "No normalization auth bypass differential", "info", 0.85,
                    (
                        f"Baseline returned HTTP {baseline.status} and no safe auth-filter bypass condition applied "
                        f"(public route, PII-adjacent path skipped for normalization, or unauthenticated success rejected)."
                    ),
                    evidence_id=baseline.evidence_id,
                ),
                RequestSpec("GET", url), None, agent_id, task_id,
                negative_request=RequestSpec("GET", url), methodology="api-differential",
                baseline_evidence_id=baseline_spec.evidence_id,
            )

        parts = urlsplit(url)
        segments = [s for s in parts.path.split("/") if s]
        first = segments[0] if segments else ""
        last = segments[-1] if segments else ""
        variants = []
        # Double-slash prefix (proxy vs framework normalization difference).
        variants.append(urlunsplit((parts.scheme, parts.netloc, "//" + "/".join(segments), parts.query, "")))
        # Dot-segment after first path component.
        if len(segments) >= 2:
            variants.append(urlunsplit((parts.scheme, parts.netloc, f"/{first}/./" + "/".join(segments[1:]), parts.query, "")))
        # Path parameter semicolon on final segment (Java/JAX-RS matrix parameter handling).
        if last and ";" not in last:
            tail = "/" + "/".join(segments[:-1]) + ("/" if len(segments) > 1 else "") + last + ";"
            variants.append(urlunsplit((parts.scheme, parts.netloc, tail, parts.query, "")))

        tried = []
        for variant_url in variants:
            if variant_url == url:
                continue
            try:
                test = self._get(variant_url, agent_id, task_id, headers=base_headers)
            except Exception as exc:  # noqa: BLE001
                tried.append({"variant": variant_url, "error": str(exc)[:80]})
                continue
            tried.append({"variant": variant_url, "status": test.status, "evidence_id": test.evidence_id})
            if is_success_data(test) and baseline.status in (401, 403) and test.status == 200:
                # Independent replay of BOTH control and variant before claiming candidacy.
                replay_b = self._get(url, agent_id, task_id, headers=base_headers)
                replay_t = self._get(variant_url, agent_id, task_id, headers=base_headers)
                if replay_b.status in (401, 403) and is_success_data(replay_t) and not is_error_envelope(replay_t.text):
                    return self.methods.record(
                        Assessment(
                            Verdict.CANDIDATE, "Authentication filter bypass via path normalization",
                            "high", 0.8,
                            f"Canonical path returned HTTP {replay_b.status} (auth required) while path-normalized variant "
                            f"{urlsplit(variant_url).path} returned HTTP 200 with non-error, non-SPA data on independent replay.",
                            evidence=verbatim_evidence(replay_t), evidence_id=replay_t.evidence_id,
                            required_next_validation="Confirm the normalized path reaches the protected handler and establish what non-public data/action it exposes.",
                            root_cause="auth-filter-normalization-bypass",
                            detail={"baseline_url": url, "variant_url": variant_url},
                        ),
                        RequestSpec("GET", variant_url), None, agent_id, task_id,
                        methodology="api-differential", baseline_evidence_id=replay_b.evidence_id,
                    )

        return self.methods.record(
            Assessment(
                Verdict.NEGATIVE, "Path normalization does not bypass authentication", "info", 0.85,
                f"Baseline stayed HTTP {baseline.status}; none of {len(variants)} bounded path-normalization variants "
                "produced verified non-error data (200 error envelopes and SPA shells excluded).",
                evidence_id=baseline.evidence_id,
            ),
            RequestSpec("GET", url), None, agent_id, task_id,
            negative_request=RequestSpec("GET", url), methodology="api-differential",
            baseline_evidence_id=baseline_spec.evidence_id,
        )
